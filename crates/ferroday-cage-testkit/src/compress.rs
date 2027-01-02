//! A document compressed whole, as a test hands one to a reader.
//!
//! Each at its fastest setting, since a test compresses only to have something
//! to decompress. A test that asserts how small the result is compresses at
//! the level the assertion needs instead.

use std::io::Write;

/// `data` as one gzip member.
pub fn gzip(data: &[u8]) -> Vec<u8> {
    gzip_at(data, 1)
}

/// `data` as one gzip member, compressed at `level`, zero to nine.
pub fn gzip_at(data: &[u8], level: u32) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(level));
    encoder.write_all(data).expect("a vector takes the stream");
    encoder.finish().expect("the gzip member closes")
}

/// The CRC-32 of `data`, the checksum a gzip trailer and an xz header state.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

/// `data` as one xz stream.
pub fn xz(data: &[u8]) -> Vec<u8> {
    let mut writer = lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(1))
        .expect("an xz writer");
    writer.write_all(data).expect("a vector takes the stream");
    writer.finish().expect("the xz stream closes")
}

/// `data` as one xz stream of blocks that each hold `block` bytes of it, and
/// no fewer than 4 KiB, as `xz` writes a large file where it compresses on
/// several threads.
pub fn xz_blocks(data: &[u8], block: u64) -> Vec<u8> {
    let mut options = lzma_rust2::XzOptions::with_preset(1);
    // The writer makes no block smaller than its dictionary, and takes no
    // dictionary under 4 KiB.
    options.lzma_options.dict_size = u32::try_from(block).unwrap_or(u32::MAX).max(4096);
    options.set_block_size(std::num::NonZeroU64::new(block));
    let mut writer = lzma_rust2::XzWriter::new(Vec::new(), options).expect("an xz writer");
    writer.write_all(data).expect("a vector takes the stream");
    writer.finish().expect("the xz stream closes")
}

/// `data` as one LZMA stream of unknown size, closed by its end marker, the
/// shape `xz --format=lzma` writes.
pub fn lzma(data: &[u8]) -> Vec<u8> {
    let mut writer = lzma_rust2::LzmaWriter::new_use_header(
        Vec::new(),
        &lzma_rust2::LzmaOptions::with_preset(1),
        None,
    )
    .expect("an lzma writer");
    writer.write_all(data).expect("a vector takes the stream");
    writer.finish().expect("the lzma stream closes")
}

/// `data` as one zstd frame.
pub fn zstd(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}
