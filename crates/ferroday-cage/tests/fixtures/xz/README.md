# xz files

Seven small files that `xz` 5.8.4 wrote, one for each way the format lays out
a file: for the tests that read a file a block at a time, and for the fuzz
target that decompresses to start from.

All but one hold the same 12 KiB of repeating English words. Each was written
with a 4 KiB dictionary, so that a few kibibytes make several blocks.

| File | What `xz` was given beside `--lzma2=dict=4KiB` | Blocks | Check |
| --- | --- | --- | --- |
| `one-block.xz` | `-T1 --check=crc32` | 1 | CRC32 |
| `unsized-blocks.xz` | `-T1 --check=crc64 --block-size=4KiB` | 3, their sizes not in their headers | CRC64 |
| `sized-blocks.xz` | `-T2 --check=crc64 --block-size=4KiB` | 3, their sizes in their headers | CRC64 |
| `filtered-sha256.xz` | `-T1 --check=sha256 --x86 --block-size=5KiB` | 3, behind the x86 filter | SHA-256 |
| `unchecked.xz` | `-T1 --check=none --block-size=6KiB` | 2 | none |
| `stored-chunks.xz` | `-T1 --check=crc32 --block-size=4KiB` | 2 | CRC32 |
| `joined.xz` | see below | 1, then 0, then 3 | CRC32, CRC64 |

`stored-chunks.xz` holds 4,200 bytes that do not compress, the SHA-256 digests
of 132 two-byte counters, so its blocks hold chunks of stored bytes.

`joined.xz` is three streams. The first holds the first 3,000 bytes of the
words, eight zero bytes follow it, the second is the stream `xz` writes of no
input, the third holds the rest of the words in blocks of 4 KiB, and four zero
bytes end the file.
