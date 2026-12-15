# Tar archives

Two small uncompressed archives GNU tar 1.35 wrote of one tree, for the fuzz
target that extracts an archive to start from. A change to an archive that is
not compressed still reaches the reader, where one to a compressed stream
seldom decodes.

- `pax.tar`, in the pax format, has a path past 100 bytes, an extended
  attribute and access control lists beside the rest.
- `gnu.tar`, in the GNU format, has a sparse file in that format's own member.

Each holds directories, one its owner cannot write among them, a file and a hard
link to it, symbolic links inside the tree and out of it, a named pipe and a
sparse file. Every entry belongs to root, and is stamped 1200000000.
