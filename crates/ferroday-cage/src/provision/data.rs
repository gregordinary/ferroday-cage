//! The bytes of one file copied into another with its holes kept
//! ([`copy_data`]), where the two are files this process holds open: what a
//! fork and an apply of a change set, and the overlay laid into a root between
//! configure waves, copy a file by.

use std::os::fd::BorrowedFd;

use rustix::fs::{self, SeekFrom};
use rustix::io::Errno;

use crate::mechanism::frame::write_each;

/// Copies the first `size` bytes of `from` into `to`, which is empty, keeping
/// the holes of a sparse file as holes: only the ranges `from` holds data in
/// are copied, and `to` is extended to `size` after. `ESTALE` where `from`
/// holds fewer bytes than `size`, which past its end reads as a hole.
pub(super) fn copy_data(from: BorrowedFd<'_>, to: BorrowedFd<'_>, size: u64) -> Result<(), Errno> {
    // What a file of data and no holes comes to is one copy, after which `to`
    // is as long as `size`, and so there is nothing to extend or to check.
    if size == 0 {
        return Ok(());
    }
    let mut at = 0u64;
    while at < size {
        let data = match fs::seek(from, SeekFrom::Data(at)) {
            Ok(data) => data,
            // Nothing but a hole from here on.
            Err(Errno::NXIO) => break,
            // A filesystem that cannot tell holes: copy the rest whole.
            Err(Errno::INVAL | Errno::OPNOTSUPP) => return copy_range(from, to, at, size - at),
            Err(errno) => return Err(errno),
        };
        if data >= size {
            break;
        }
        let hole = fs::seek(from, SeekFrom::Hole(data))?.min(size);
        copy_range(from, to, data, hole - data)?;
        if hole == size {
            return Ok(());
        }
        at = hole;
    }
    if fs::seek(from, SeekFrom::End(0))? < size {
        return Err(Errno::STALE);
    }
    fs::ftruncate(to, size)
}

/// Copies `len` bytes of `from` at `offset` into `to` at the same offset,
/// through `copy_file_range` where the kernel copies between the two, and a
/// buffer where it does not. `ESTALE` where `from` ends first.
fn copy_range(
    from: BorrowedFd<'_>,
    to: BorrowedFd<'_>,
    offset: u64,
    len: u64,
) -> Result<(), Errno> {
    let mut done = 0u64;
    while done < len {
        let (mut off_in, mut off_out) = (offset + done, offset + done);
        let want = usize::try_from(len - done).unwrap_or(usize::MAX);
        match fs::copy_file_range(from, Some(&mut off_in), to, Some(&mut off_out), want) {
            Ok(0) => return Err(Errno::STALE),
            Ok(copied) => done += copied as u64,
            Err(Errno::INTR) => continue,
            Err(Errno::XDEV | Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS) => {
                return copy_buffered(from, to, offset + done, len - done);
            }
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

/// [`copy_range`] through a buffer.
fn copy_buffered(
    from: BorrowedFd<'_>,
    to: BorrowedFd<'_>,
    offset: u64,
    len: u64,
) -> Result<(), Errno> {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    while done < len {
        let want = buffer
            .len()
            .min(usize::try_from(len - done).unwrap_or(usize::MAX));
        let read = match rustix::io::pread(from, &mut buffer[..want], offset + done) {
            Ok(0) => return Err(Errno::STALE),
            Ok(read) => read,
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(errno),
        };
        let end = offset + done + read as u64;
        write_each(&buffer[..read], |rest| {
            rustix::io::pwrite(to, rest, end - rest.len() as u64)
        })?;
        done += read as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use ferroday_cage_testkit::scratch::Scratch;
    use rustix::fs::{Mode, OFlags};

    use super::*;

    /// A file cut short since its size was read is refused, however little of
    /// it is left, rather than copied as a hole to the size it had.
    #[test]
    fn a_file_shorter_than_its_size_is_not_copied() {
        let scratch = Scratch::new("apply-short");
        let from = fs::open(
            scratch.join("from"),
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .unwrap();
        rustix::io::write(&from, b"data").unwrap();
        for (size, outcome) in [
            (4, Ok(())),
            (5, Err(Errno::STALE)),
            (1 << 20, Err(Errno::STALE)),
        ] {
            let to = std::fs::File::create(scratch.join("to")).unwrap();
            assert_eq!(
                copy_data(from.as_fd(), to.as_fd(), size),
                outcome,
                "{size} bytes"
            );
        }
        fs::ftruncate(&from, 0).unwrap();
        let to = std::fs::File::create(scratch.join("to")).unwrap();
        assert_eq!(
            copy_data(from.as_fd(), to.as_fd(), 1),
            Err(Errno::STALE),
            "an empty file"
        );
        // A hole to the end is what the file holds.
        fs::ftruncate(&from, 1 << 20).unwrap();
        assert_eq!(copy_data(from.as_fd(), to.as_fd(), 1 << 20), Ok(()));
    }
}
