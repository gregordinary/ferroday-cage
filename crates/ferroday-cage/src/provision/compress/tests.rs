use super::*;

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// A tar stream of one file, without the two blocks that end a stream, so
/// that two of them joined read as one stream. Used to prove that a
/// multi-member wrapper delivers every member's bytes.
fn tar_of(name: &str, contents: &[u8]) -> Vec<u8> {
    ferroday_cage_testkit::tar::Tar::new()
        .file(name, 0o644, contents)
        .unterminated()
}

#[test]
fn concatenated_gzip_members_all_decode() {
    // Two gzip members in one file is one legal gzip stream — `pigz` emits
    // them, and so does `cat a.gz b.gz`. A single-member decoder stops
    // silently at the first, and the tar reader tolerates a missing
    // terminator at end of input, so the result would be a rootfs missing
    // everything past the first member with no error anywhere.
    use ferroday_cage_testkit::compress::gzip;

    let first = tar_of("first", b"one\n");
    let second = tar_of("second", b"two\n");
    let mut stream = gzip(&first);
    stream.extend_from_slice(&gzip(&second));

    let (codec, mut reader) = decoder(stream.as_slice()).expect("the head reads");
    assert_eq!(codec, Codec::Gzip);
    let mut decoded = Vec::new();
    reader
        .read_to_end(&mut decoded)
        .expect("the stream decodes");
    let mut expected = first.clone();
    expected.extend_from_slice(&second);
    assert_eq!(decoded, expected, "both members decoded");
}

#[test]
fn zero_padding_after_the_last_gzip_member_is_read_as_gzip_reads_it() {
    // What gzip 1.12 reads silently, measured: any run of zeros from the
    // last member's end to the end of the stream, which bsdtar leaves when
    // it fills a record after compressing.
    let first = tar_of("first", b"one\n");
    let second = tar_of("second", b"two\n");
    for zeros in [1, 4, 10_117] {
        let mut stream = ferroday_cage_testkit::compress::gzip(&first);
        stream.resize(stream.len() + zeros, 0);
        assert_eq!(
            decode_all(&stream).expect("padding is read past"),
            first,
            "{zeros}"
        );

        let mut stream = ferroday_cage_testkit::compress::gzip(&first);
        stream.extend_from_slice(&ferroday_cage_testkit::compress::gzip(&second));
        stream.resize(stream.len() + zeros, 0);
        assert_eq!(
            decode_all(&stream).expect("both members, then padding"),
            [&first[..], &second].concat(),
            "{zeros}",
        );
    }
}

#[test]
fn bytes_after_a_gzip_member_that_gzip_complains_of_are_refused() {
    // Each of these makes gzip 1.12 exit nonzero, as "trailing garbage
    // ignored" or "unexpected end of file": zeros that a member follows,
    // zeros that anything but zeros follows, and bytes that are not zeros
    // and not a member.
    let member = ferroday_cage_testkit::compress::gzip(&tar_of("first", b"one\n"));
    let between = [&member[..], &[0u8; 16], &member].concat();
    let then_junk = [&member[..], &[0u8; 16], b"x"].concat();
    let junk = [&member[..], b"ABCD"].concat();
    let lone = [&member[..], &[0xff]].concat();
    for (case, stream) in [
        ("zeros between members", between),
        ("zeros then junk", then_junk),
        ("junk", junk),
        ("one stray byte", lone),
    ] {
        decode_all(&stream).expect_err(case);
    }
}

#[test]
fn a_fixture_declares_the_dictionary_it_names() {
    // The tests below name a dictionary in mebibytes and assert what the
    // decoder does about it, which is only meaningful if the byte written
    // into the header declares that dictionary and not a neighbouring one.
    // Each step of the encoding is half a doubling, so a byte one out
    // declares half or twice what was meant, and the refusal tests would
    // still pass while covering a different number.
    //
    // The format's own table: property `p` under 40 declares
    // `(2 | (p & 1)) << (p / 2 + 11)`, and 40 declares `0xFFFFFFFF`.
    for (bytes, property) in [
        (4 * 1024_u64, 0_u8),
        (8 * 1024 * 1024, 22),
        (64 * 1024 * 1024, 28),
        (128 * 1024 * 1024, 30),
        (2048 * 1024 * 1024, 38),
    ] {
        assert_eq!(dictionary_property(bytes), property, "{bytes} bytes");
    }
}

/// The LZMA2 dictionary property byte that declares `bytes`.
///
/// Only the even properties, which are the powers of two: property `p`
/// declares `2^(p / 2 + 12)`, so `p` is `(log2(bytes) - 12) * 2`. The odd
/// ones are the halfway steps, which no fixture here needs.
fn dictionary_property(bytes: u64) -> u8 {
    assert!(bytes.is_power_of_two(), "{bytes} is a power of two");
    (bytes.trailing_zeros() as u8 - 12) * 2
}

/// The LZMA2 filter's id in a block header's filter chain.
const LZMA2_FILTER_ID: u64 = 0x21;

/// A CRC32 over `bytes`, which every xz header carries one of.
fn crc32(bytes: &[u8]) -> [u8; 4] {
    ferroday_cage_testkit::compress::crc32(bytes).to_le_bytes()
}

/// `value` as the format's variable-length integer.
fn vli(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 0x80 {
        out.push((value as u8 & 0x7F) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// `data` as an LZMA2 stream of one uncompressed chunk.
///
/// LZMA2 admits uncompressed chunks — control byte, a big-endian size less
/// one, then the bytes — so a fixture needs no encoder to be a real stream
/// a real decoder decodes. `0x01` resets the dictionary, which the first
/// chunk must, and `0x00` ends the stream.
fn lzma2_uncompressed(data: &[u8]) -> Vec<u8> {
    // No bytes are no chunk at all: the end alone.
    if data.is_empty() {
        return vec![0x00];
    }
    assert!(data.len() <= 0x10000);
    let mut out = vec![0x01];
    out.extend_from_slice(&((data.len() - 1) as u16).to_be_bytes());
    out.extend_from_slice(data);
    out.push(0x00);
    out
}

/// One block of an xz fixture: what dictionary it declares, what it holds,
/// and whether its header declares the compressed size the walk needs to
/// step over it.
pub(super) struct Block<'a> {
    pub(super) dictionary: u64,
    pub(super) data: &'a [u8],
    pub(super) declare_size: bool,
}

impl<'a> Block<'a> {
    /// A block declaring `dictionary` over `data`, with its compressed size
    /// stated as every threaded encoder states it.
    pub(super) fn new(dictionary: u64, data: &'a [u8]) -> Block<'a> {
        Block {
            dictionary,
            data,
            declare_size: true,
        }
    }
}

/// An xz stream carrying `blocks`, checked the way `check` says.
///
/// Built by hand rather than by an encoder because the point of every test
/// below is a block the encoder would not write: a second block declaring a
/// different dictionary from the first, or a header that declines to say
/// how long its block is.
///
/// The check is a parameter because it is what separates one block from the
/// next, and a fixture written with only one of the format's check sizes
/// could not catch a reader that placed the following header wrongly. The
/// archives this crate reads use CRC32 and CRC64.
pub(super) fn xz_stream(check: Check, blocks: &[Block<'_>]) -> Vec<u8> {
    let flags = [0x00u8, check.id()];
    let mut out = XZ_MAGIC.to_vec();
    out.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&flags));

    let mut records: Vec<(u64, u64)> = Vec::new();
    for block in blocks {
        let payload = lzma2_uncompressed(block.data);
        // Flags: one filter, and the compressed size where it is declared.
        let mut body = vec![if block.declare_size { 0x40 } else { 0x00 }];
        if block.declare_size {
            body.extend_from_slice(&vli(payload.len() as u64));
        }
        body.extend_from_slice(&vli(LZMA2_FILTER_ID));
        body.extend_from_slice(&vli(1));
        body.push(dictionary_property(block.dictionary));
        // The header is a multiple of four including its size byte and
        // CRC32, and is zero-padded up to it.
        let size = (body.len() + 1 + 4).div_ceil(4) * 4;
        body.resize(size - 1 - 4, 0);
        let mut header = vec![(size / 4 - 1) as u8];
        header.extend_from_slice(&body);
        header.extend_from_slice(&crc32(&header));

        out.extend_from_slice(&header);
        out.extend_from_slice(&payload);
        // Block padding to a four-byte multiple of the compressed data,
        // and then the check over what the block decodes to.
        out.resize(out.len() + (4 - payload.len() % 4) % 4, 0);
        out.extend_from_slice(&check.over(block.data));
        // The index records the block unpadded: header, data, and check.
        records.push((
            (header.len() + payload.len()) as u64 + check.size(),
            block.data.len() as u64,
        ));
    }

    // The index: the indicator, the record count, two integers per record,
    // padding to a multiple of four, and a CRC32 over all of it.
    let mut index = vec![0x00];
    index.extend_from_slice(&vli(records.len() as u64));
    for (unpadded, uncompressed) in &records {
        index.extend_from_slice(&vli(*unpadded));
        index.extend_from_slice(&vli(*uncompressed));
    }
    index.resize(index.len() + (4 - index.len() % 4) % 4, 0);
    let index_size = index.len() + 4;
    index.extend_from_slice(&crc32(&index));
    out.extend_from_slice(&index);

    // The footer: a CRC32 over the backward size and the flags, then both,
    // then the closing signature.
    let mut footer = ((index_size / 4 - 1) as u32).to_le_bytes().to_vec();
    footer.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&footer));
    out.extend_from_slice(&footer);
    out.extend_from_slice(b"YZ");
    out
}

/// The check a fixture's blocks carry.
#[derive(Clone, Copy)]
pub(super) enum Check {
    /// No check at all, which the format allows and which keeps a fixture
    /// about something else from also being about a checksum.
    None,
    /// What a Gentoo stage3 and most of the Debian pool carry.
    Crc32,
}

impl Check {
    /// The id the stream flags carry.
    fn id(self) -> u8 {
        match self {
            Check::None => 0x00,
            Check::Crc32 => 0x01,
        }
    }

    /// How many bytes follow each block, which is what places the next
    /// block header. The format sizes checks in threes: id 0 is none, 1 to
    /// 3 are four bytes, 4 to 6 are eight, and so on.
    fn size(self) -> u64 {
        match self.id() {
            0 => 0,
            id => 4 << ((u64::from(id) - 1) / 3),
        }
    }

    /// The check itself, over what the block decodes to.
    fn over(self, data: &[u8]) -> Vec<u8> {
        match self {
            Check::None => Vec::new(),
            Check::Crc32 => crc32(data).to_vec(),
        }
    }
}

pub(super) const MIB: u64 = 1024 * 1024;

/// The message an over-budget decode is refused with, or a panic naming
/// what happened instead.
///
/// Driven through [`decoder`], so what is asserted is the path a
/// provisioning run takes rather than a component of it. A refused block is
/// refused as its header is parsed, before anything it declared is
/// allocated, so a fixture may name any dictionary it likes.
fn refusal(bytes: &[u8]) -> String {
    match decode_all(bytes) {
        Err(err) if err.kind() == io::ErrorKind::OutOfMemory => err.to_string(),
        Err(err) => panic!("expected a memory refusal, got {err}"),
        Ok(decoded) => panic!("expected a memory refusal, decoded {} bytes", decoded.len()),
    }
}

#[test]
fn a_fixture_stream_is_one_a_real_decoder_decodes() {
    // The fixtures are hand-built, so this is what keeps the tests below
    // honest: what `xz_stream` writes is a stream the decoder accepts, and a
    // bound that refused everything could not hide behind a bad fixture.
    let bytes = xz_stream(
        Check::Crc32,
        &[
            Block::new(4096, b"one\n"),
            Block::new(4096, b"two\n"),
            Block::new(4096, b"three\n"),
        ],
    );
    assert_eq!(
        decode_all(&bytes).expect("the fixture decodes"),
        b"one\ntwo\nthree\n"
    );
}

#[test]
fn an_over_budget_dictionary_is_refused() {
    // The whole point, on the simplest shape: one block asking for more
    // than the budget, refused as its header is parsed.
    let bytes = xz_stream(Check::Crc32, &[Block::new(256 * MIB, b"payload")]);
    let err = refusal(&bytes);
    assert!(
        err.contains("128 MiB"),
        "the bound in force is named: {err}"
    );
    assert!(
        err.contains("mem_limit_kb"),
        "the decoder's own reason survives: {err}",
    );
}

#[test]
fn a_later_blocks_dictionary_is_also_capped() {
    // Every block declares its own dictionary and every one is allocated,
    // so a file whose first block is ordinary and whose second asks for 2
    // GiB costs the 2 GiB -- and then decodes successfully, reporting
    // nothing. A check of the front of the file admits exactly this file.
    let bytes = xz_stream(
        Check::Crc32,
        &[
            Block::new(8 * MIB, b"an ordinary first block"),
            Block::new(2048 * MIB, b"and a hostile second one"),
        ],
    );
    refusal(&bytes);
}

#[test]
fn the_last_of_many_blocks_is_still_checked() {
    // A real archive is not two blocks. A Gentoo stage3 is one stream of
    // seventy-five, each declaring 8 MiB, and every one of them is
    // allocated in turn -- so the bound has to still apply at the end of a
    // long stream, not only just after the front of it.
    let mut blocks: Vec<Block<'_>> = (0..75).map(|_| Block::new(8 * MIB, b"ordinary")).collect();
    decode_all(&xz_stream(Check::Crc32, &blocks)).expect("seventy-five decode clean");

    blocks.push(Block::new(512 * MIB, b"hostile"));
    refusal(&xz_stream(Check::Crc32, &blocks));
}

#[test]
fn a_stream_carrying_no_check_is_bounded_too() {
    // Zero is one of the check sizes the format allows, and the check is
    // what separates one block from the next. A reader that sized it wrongly
    // would look for the second header in the wrong place.
    let bytes = xz_stream(
        Check::None,
        &[
            Block::new(8 * MIB, b"an ordinary first block"),
            Block::new(512 * MIB, b"and a hostile second one"),
        ],
    );
    refusal(&bytes);
}

#[test]
fn a_dictionary_in_a_second_stream_is_also_capped() {
    // Concatenated streams are legal and the decoder is told to read them
    // all, so the bound has to survive an index and a footer.
    let mut bytes = xz_stream(Check::Crc32, &[Block::new(8 * MIB, b"an ordinary stream")]);
    bytes.extend_from_slice(&xz_stream(
        Check::Crc32,
        &[Block::new(512 * MIB, b"a hostile one")],
    ));
    refusal(&bytes);
}

#[test]
fn stream_padding_between_streams_does_not_lose_the_bound() {
    // Four zero bytes may sit between two streams. Mistaking them for the
    // start of a header, or for the end of the file, would stop one stream
    // early and silently.
    let mut bytes = xz_stream(Check::Crc32, &[Block::new(8 * MIB, b"an ordinary stream")]);
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    bytes.extend_from_slice(&xz_stream(
        Check::Crc32,
        &[Block::new(512 * MIB, b"a hostile one")],
    ));
    refusal(&bytes);
}

#[test]
fn trailing_stream_padding_comes_in_whole_words() {
    // Padding after the last stream is a multiple of four zero bytes. Two
    // are neither padding nor the start of a stream, so the file is not a
    // valid xz file and is refused rather than read as complete.
    let stream = xz_stream(Check::Crc32, &[Block::new(4096, b"payload")]);
    let mut aligned = stream.clone();
    aligned.extend_from_slice(&[0; 4]);
    assert_eq!(
        decode_all(&aligned).expect("whole-word padding decodes"),
        b"payload"
    );
    let mut unaligned = stream;
    unaligned.extend_from_slice(&[0; 2]);
    decode_all(&unaligned).expect_err("two bytes of padding are refused");
}

#[test]
fn a_block_declaring_no_compressed_size_is_bounded_too() {
    // `xz -T1 --block-size=...` writes headers without a compressed size,
    // and the next header is then findable only by decoding this block to
    // its LZMA2 end marker. A bound applied by walking the container from
    // outside stops at such a header, having no way to find what follows;
    // the decoder is already inside and does not have to look. The legal
    // stream still decodes, and the hostile one is still refused.
    let ordinary = xz_stream(
        Check::Crc32,
        &[Block {
            dictionary: 8 * MIB,
            data: b"payload",
            declare_size: false,
        }],
    );
    assert_eq!(
        decode_all(&ordinary).expect("a legal stream decodes"),
        b"payload"
    );

    let hostile = xz_stream(
        Check::Crc32,
        &[
            Block {
                dictionary: 8 * MIB,
                data: b"payload",
                declare_size: false,
            },
            Block {
                dictionary: 512 * MIB,
                data: b"hostile",
                declare_size: false,
            },
        ],
    );
    refusal(&hostile);
}

#[test]
fn a_dictionary_of_exactly_the_cap_is_admitted() {
    // The boundary is inclusive, which is what the budget's slack over
    // [`MAX_LZMA_DICTIONARY`] buys: the decoder counts its own tables against
    // the budget as well as the dictionary, so a budget of the cap exactly
    // would refuse a block declaring the cap exactly. 64 MiB -- what `xz -9`
    // writes, and the largest observed in the archives this crate reads --
    // is well inside it.
    for dictionary in [64 * MIB, MAX_LZMA_DICTIONARY] {
        let bytes = xz_stream(Check::Crc32, &[Block::new(dictionary, b"payload")]);
        assert_eq!(
            decode_all(&bytes).expect("a dictionary at or under the cap is admitted"),
            b"payload",
            "dictionary {dictionary}",
        );
    }
}

#[test]
fn a_truncated_stream_is_refused_rather_than_decoded_short() {
    // Every prefix of a real stream long enough to be sniffed as xz. Each is
    // a decode that runs out of input, and each must return and fail: a
    // prefix decoded as though it were whole hands the tar reader a short
    // archive, which it can accept without a terminator. None of them is a
    // memory refusal.
    let bytes = xz_stream(
        Check::Crc32,
        &[
            Block::new(8 * MIB, b"first block"),
            Block::new(8 * MIB, b"second block"),
        ],
    );
    for cut in XZ_MAGIC.len()..bytes.len() {
        match decode_all(&bytes[..cut]) {
            Ok(decoded) => panic!("cut at {cut}: decoded {decoded:?}"),
            Err(err) => assert_ne!(
                err.kind(),
                io::ErrorKind::OutOfMemory,
                "cut at {cut}: a truncation is not a memory refusal",
            ),
        }
    }
}

#[test]
fn an_empty_read_mid_block_loses_nothing() {
    // A read into no space asks for nothing and must change nothing. The
    // decoder beneath takes a read that produces nothing for the end of the
    // block in progress, so the reader answers this one itself.
    let bytes = xz_stream(Check::Crc32, &[Block::new(4096, b"one block of payload")]);
    let (codec, mut reader) = decoder(&bytes[..]).expect("the head reads");
    assert_eq!(codec, Codec::Xz);
    let mut first = [0u8; 4];
    reader.read_exact(&mut first).expect("the block starts");
    assert_eq!(reader.read(&mut []).expect("an empty read"), 0);
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).expect("the block continues");
    assert_eq!([&first[..], &rest].concat(), b"one block of payload");
}

/// A reader that hands out one byte per read, the shortest answer short of
/// end of input that `Read` allows. A pipe or a socket delivering bytes as
/// they arrive answers this way, and so does a buffered reader at the end
/// of each refill.
struct OneByte<'a>(&'a [u8]);

impl Read for OneByte<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match (buf.first_mut(), self.0.split_first()) {
            (Some(slot), Some((byte, rest))) => {
                *slot = *byte;
                self.0 = rest;
                Ok(1)
            }
            _ => Ok(0),
        }
    }
}

/// Fully decodes `bytes` through [`decoder`], read from a source that
/// answers one byte at a time.
fn decode_one_byte_at_a_time(bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
    let (_, mut reader) = decoder(OneByte(bytes))?;
    let mut out = Vec::new();
    reader.read_to_end(&mut out).map_err(refused)?;
    Ok(out)
}

/// The decoder's own failure, from a read whose source cannot fail: every
/// failure there is a refusal, and arrives marked as one.
fn refused(err: io::Error) -> io::Error {
    match Refusal::of(err) {
        Ok(refusal) => refusal.into_cause(),
        Err(err) => panic!("a source held in memory failed: {err}"),
    }
}

#[test]
fn block_padding_split_across_reads_still_decodes() {
    // Each block's compressed data is padded to a four-byte boundary with
    // one to three zero bytes. A source that answers a byte at a time
    // splits every padding of two or three bytes across reads, which is
    // where a buffered source splits one whenever a refill falls inside
    // it. These blocks carry every padding width, including none, and none
    // of it may decide whether a valid archive decodes.
    let data: [&[u8]; 6] = [b"a", b"ab", b"abc", b"abcd", b"abcde", b"abcdef"];
    let blocks: Vec<Block<'_>> = data.iter().map(|data| Block::new(4096, data)).collect();
    let bytes = xz_stream(Check::Crc32, &blocks);
    assert_eq!(
        decode_one_byte_at_a_time(&bytes).expect("a valid multi-block stream decodes"),
        data.concat(),
    );
}

#[test]
fn a_long_run_of_empty_streams_decodes() {
    // An empty xz stream is thirty-two bytes, and concatenated streams are
    // one legal file. A decoder that took each next stream by recursing
    // would exhaust its stack on a run of them a megabyte long, aborting
    // the process rather than failing the decode; this run is several
    // times what that takes on a test thread's stack.
    let empty = xz_stream(Check::None, &[]);
    assert_eq!(
        empty.len(),
        32,
        "the fixture is the smallest stream there is"
    );
    let mut bytes = empty.repeat(20_000);
    bytes.extend_from_slice(&xz_stream(Check::Crc32, &[Block::new(4096, b"payload")]));
    assert_eq!(
        decode_all(&bytes).expect("every stream decodes"),
        b"payload"
    );
}

#[test]
fn concatenated_xz_streams_all_decode() {
    // The same shape for xz, which the module claims to handle and no test
    // pinned.
    use ferroday_cage_testkit::compress::xz;
    let first = tar_of("first", b"one\n");
    let second = tar_of("second", b"two\n");
    let mut stream = xz(&first);
    stream.extend_from_slice(&xz(&second));

    let (codec, mut reader) = decoder(stream.as_slice()).expect("the head reads");
    assert_eq!(codec, Codec::Xz);
    let mut decoded = Vec::new();
    reader
        .read_to_end(&mut decoded)
        .expect("the stream decodes");
    let mut expected = first.clone();
    expected.extend_from_slice(&second);
    assert_eq!(decoded, expected, "both streams decoded");
}

/// `payload` as the encoder writes it under `options`, with a dictionary
/// small enough that `block` bytes of it are a block of their own.
fn encoded(payload: &[u8], mut options: lzma_rust2::XzOptions, block: u64) -> Vec<u8> {
    options.lzma_options.dict_size = 4096;
    options.set_block_size(std::num::NonZeroU64::new(block));
    let mut writer = lzma_rust2::XzWriter::new(Vec::new(), options).expect("an xz writer");
    std::io::Write::write_all(&mut writer, payload).expect("a vector takes the stream");
    writer.finish().expect("the xz stream finishes")
}

/// The files the two ways of reading xz are compared over: every layout a
/// block and a stream come in.
fn xz_layouts() -> Vec<(&'static str, Vec<u8>)> {
    let three = [
        Block::new(4096, b"the first block"),
        Block::new(8 * MIB, b"a second, of another dictionary"),
        Block::new(4096, b"and a third"),
    ];
    let unsized_blocks: Vec<Block<'_>> = three
        .iter()
        .map(|block| Block {
            declare_size: false,
            ..Block::new(block.dictionary, block.data)
        })
        .collect();
    let empty = xz_stream(Check::None, &[]);
    let one = xz_stream(Check::Crc32, &[Block::new(4096, b"one block")]);
    let payload: Vec<u8> = (0..4 * 1024u32).flat_map(u32::to_le_bytes).collect();

    let mut crc64 = lzma_rust2::XzOptions::with_preset(1);
    crc64.set_check_sum_type(lzma_rust2::CheckType::Crc64);
    let mut filtered = lzma_rust2::XzOptions::with_preset(1);
    filtered.set_check_sum_type(lzma_rust2::CheckType::Sha256);
    filtered.prepend_pre_filter(lzma_rust2::FilterType::BcjX86, 0);
    filtered.prepend_pre_filter(lzma_rust2::FilterType::Delta, 4);

    vec![
        (
            "blocks that state their size",
            xz_stream(Check::Crc32, &three),
        ),
        (
            "blocks that do not",
            xz_stream(Check::None, &unsized_blocks),
        ),
        (
            "a block of no bytes among others",
            xz_stream(
                Check::Crc32,
                &[
                    Block::new(4096, b"before"),
                    Block::new(4096, b""),
                    Block::new(4096, b"after"),
                ],
            ),
        ),
        ("a stream of no blocks", empty.clone()),
        (
            "streams joined, one of them empty, with padding",
            [&one[..], &[0; 8], &empty, &one, &[0; 4]].concat(),
        ),
        (
            "compressed blocks under a CRC64",
            encoded(&payload, crc64, 4096),
        ),
        (
            "filtered blocks under a SHA-256",
            encoded(&payload, filtered, 6000),
        ),
    ]
}

#[test]
fn an_xz_file_reads_a_block_at_a_time_as_it_reads_whole() {
    for (layout, file) in xz_layouts() {
        // The layouts are what they are named for only if they decode.
        decode_all(&file).unwrap_or_else(|err| panic!("{layout}: {err}"));
        xz::exercise_every_plan(&file, u64::MAX);
    }
}

#[test]
fn an_xz_file_cut_short_or_damaged_is_refused_alike_a_block_at_a_time_and_whole() {
    // Every prefix, and every byte changed three ways: one bit, the bit that
    // continues a number, and all of them. Whatever each does to the file,
    // the two readers give the same bytes and then the same refusal.
    let layouts = xz_layouts();
    cut_short_and_damaged(layouts.iter().map(|(_, file)| &file[..]));
}

/// Decodes every prefix of each of `files`, and each with every byte changed
/// three ways, each way [`xz::exercise`] compares.
///
/// Each file is tried on a thread of its own. The decoding on other threads
/// starts some for every one of the hundreds of thousands of files this
/// makes, which is most of what the comparison costs.
fn cut_short_and_damaged<'f>(files: impl Iterator<Item = &'f [u8]>) {
    std::thread::scope(|scope| {
        for file in files {
            scope.spawn(move || {
                for end in 0..file.len() {
                    xz::exercise(&file[..end], u64::MAX);
                }
                let mut damaged = file.to_vec();
                for at in 0..file.len() {
                    for flip in [0x01, 0x80, 0xFF] {
                        damaged[at] = file[at] ^ flip;
                        xz::exercise(&damaged, u64::MAX);
                    }
                    damaged[at] = file[at];
                }
            });
        }
    });
}

/// How many records the index of `file`'s last stream holds, where they are
/// few enough to be stated in one byte.
fn index_records(file: &[u8]) -> u8 {
    // Past the padding that may follow the stream, which ends in `YZ`.
    let padding = file.iter().rev().take_while(|byte| **byte == 0).count();
    let file = &file[..file.len() - padding];
    let footer = &file[file.len() - 12..];
    let backward = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
    let index = file.len() - 12 - (backward as usize + 1) * 4;
    assert_eq!(file[index], 0x00, "an index begins with its indicator");
    assert!(file[index + 1] < 0x80, "more records than one byte states");
    file[index + 1]
}

#[test]
fn the_layouts_the_encoder_writes_hold_several_blocks() {
    // What the comparisons over them are worth: a file the encoder wrote as
    // one block would compare one block with itself.
    for (layout, file) in xz_layouts() {
        if layout.contains("compressed") || layout.contains("filtered") {
            assert!(index_records(&file) >= 3, "{layout}");
        }
    }
}

/// A file `xz` wrote, of `tests/fixtures/xz`: its name, its bytes, how many
/// blocks its last stream holds and how many bytes it decodes to.
type ToolFile = (&'static str, &'static [u8], u8, usize);

/// The files of `tests/fixtures/xz`, whose `README.md` says how `xz` was asked
/// for each.
const XZ_TOOL_FILES: &[ToolFile] = &[
    (
        "one-block.xz",
        include_bytes!("../../../tests/fixtures/xz/one-block.xz"),
        1,
        12 * 1024,
    ),
    (
        "unsized-blocks.xz",
        include_bytes!("../../../tests/fixtures/xz/unsized-blocks.xz"),
        3,
        12 * 1024,
    ),
    (
        "sized-blocks.xz",
        include_bytes!("../../../tests/fixtures/xz/sized-blocks.xz"),
        3,
        12 * 1024,
    ),
    (
        "filtered-sha256.xz",
        include_bytes!("../../../tests/fixtures/xz/filtered-sha256.xz"),
        3,
        12 * 1024,
    ),
    (
        "unchecked.xz",
        include_bytes!("../../../tests/fixtures/xz/unchecked.xz"),
        2,
        12 * 1024,
    ),
    (
        "stored-chunks.xz",
        include_bytes!("../../../tests/fixtures/xz/stored-chunks.xz"),
        2,
        4200,
    ),
    (
        "joined.xz",
        include_bytes!("../../../tests/fixtures/xz/joined.xz"),
        3,
        12 * 1024,
    ),
];

#[test]
fn the_files_xz_wrote_read_a_block_at_a_time_as_they_read_whole() {
    // The layouts above are this crate's own writing, and the encoder's. These
    // are the tool's, which is what an archive's publisher runs.
    for (name, file, blocks, decoded) in XZ_TOOL_FILES {
        assert_eq!(index_records(file), *blocks, "{name}");
        let read = decode_all(file).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(read.len(), *decoded, "{name}");
        if *decoded == 12 * 1024 {
            assert!(read.starts_with(b"the "), "{name}: not the words");
            assert!(
                read.iter()
                    .all(|byte| byte.is_ascii_lowercase() || *byte == b' ')
            );
        }
        xz::exercise_every_plan(file, u64::MAX);
    }
}

#[test]
fn a_file_xz_wrote_cut_short_or_damaged_is_refused_alike_both_ways() {
    cut_short_and_damaged(XZ_TOOL_FILES.iter().map(|(_, file, _, _)| *file));
}

/// A one-block stream with its index rewritten by `edit`, which is given the
/// index from its indicator to the last record, and with the index's padding,
/// its checksum and the footer made to fit: `footer` is given the footer's
/// backward size and flags, and its checksum is made to fit them.
fn restated(edit: impl FnOnce(&mut Vec<u8>), footer: impl FnOnce(&mut [u8; 6])) -> Vec<u8> {
    let file = xz_stream(Check::Crc32, &[Block::new(4096, b"one block")]);
    let end = &file[file.len() - 12..];
    let backward = u32::from_le_bytes([end[4], end[5], end[6], end[7]]);
    let start = file.len() - 12 - (backward as usize + 1) * 4;
    // The indicator, the count, and one record of a byte each.
    let mut index = file[start..start + 4].to_vec();
    assert_eq!(index[..2], [0x00, 0x01]);
    edit(&mut index);
    index.resize(index.len().div_ceil(4) * 4, 0);
    let mut out = file[..start].to_vec();
    out.extend_from_slice(&index);
    out.extend_from_slice(&crc32(&index));
    let mut rest = [0; 6];
    rest[..4].copy_from_slice(&((index.len() / 4) as u32).to_le_bytes());
    rest[4..].copy_from_slice(&[0x00, Check::Crc32.id()]);
    footer(&mut rest);
    out.extend_from_slice(&crc32(&rest));
    out.extend_from_slice(&rest);
    out.extend_from_slice(b"YZ");
    out
}

#[test]
fn what_lies_between_blocks_is_held_to_the_decoders_own_rules() {
    let keep = |_: &mut Vec<u8>| {};
    let as_is = |_: &mut [u8; 6]| {};
    let whole = restated(keep, as_is);
    assert_eq!(decode_all(&whole).expect("it decodes"), b"one block");
    let flags = |check: u8| [&XZ_MAGIC[..], &[0, check], &crc32(&[0, check])].concat();

    // Each is a file whose checksums all hold, so what refuses it is the rule
    // named.
    let refused: Vec<(&str, Vec<u8>)> = vec![
        (
            "an index of more records than blocks",
            restated(
                |index| {
                    index[1] = 2;
                    index.extend_from_slice(&[0x20, 0x09]);
                },
                as_is,
            ),
        ),
        (
            "an index of fewer",
            restated(
                |index| {
                    index.truncate(1);
                    index.push(0);
                },
                as_is,
            ),
        ),
        (
            "a record whose unpadded size is zero",
            restated(|index| index[2] = 0, as_is),
        ),
        (
            "a number of ten bytes",
            restated(
                |index| {
                    index.truncate(2);
                    index.extend_from_slice(&[0x80; 9]);
                    index.extend_from_slice(&[0x00, 0x09]);
                },
                as_is,
            ),
        ),
        (
            "a footer whose flags are not the header's",
            restated(keep, |rest| rest[5] = Check::None.id()),
        ),
        ("three bytes of padding", [&whole[..], &[0; 3]].concat()),
        (
            "five bytes of padding before a stream",
            [&whole[..], &[0; 5], &whole].concat(),
        ),
        ("a byte that begins no stream", [&whole[..], b"x"].concat()),
        ("a magic cut short", [&whole[..], &XZ_MAGIC[..4]].concat()),
        (
            "a magic that is not one",
            [&whole[..], &[0xFD, b'7', b'z', b'X', b'Z', 0x01]].concat(),
        ),
        (
            "a second stream of a check nobody knows",
            [&whole[..], &flags(0x02)].concat(),
        ),
        (
            "a second stream with a reserved flag",
            [&whole[..], &{
                let reserved = [0x01, Check::Crc32.id()];
                [&XZ_MAGIC[..], &reserved, &crc32(&reserved)].concat()
            }]
            .concat(),
        ),
    ];
    for (case, file) in &refused {
        decode_all(file).expect_err(case);
        xz::exercise(file, u64::MAX);
    }

    // And what neither reader holds a file to.
    let accepted: Vec<(&str, Vec<u8>)> = vec![
        (
            "a record that states other sizes than its block's",
            restated(|index| index[2..4].copy_from_slice(&[0x7F, 0x7F]), as_is),
        ),
        (
            "a footer that states another size for its index",
            restated(keep, |rest| rest[0] = 0x44),
        ),
        (
            "a number written longer than it need be",
            restated(
                |index| {
                    index.truncate(1);
                    index.extend_from_slice(&[0x81, 0x00, 0x20, 0x09]);
                },
                as_is,
            ),
        ),
    ];
    for (case, file) in &accepted {
        let decoded = decode_all(file).unwrap_or_else(|err| panic!("{case}: {err}"));
        assert_eq!(decoded, b"one block", "{case}");
        xz::exercise(file, u64::MAX);
    }
}

#[test]
fn a_block_chaining_two_filters_before_lzma2_decodes() {
    // The format allows up to three filters before LZMA2, where `xz` writes
    // at most one. A chain of two, delta then x86, is decoded rather than
    // refused.
    let payload: Vec<u8> = (0..16 * 1024u32).flat_map(u32::to_le_bytes).collect();
    let mut options = lzma_rust2::XzOptions::with_preset(1);
    options.prepend_pre_filter(lzma_rust2::FilterType::BcjX86, 0);
    options.prepend_pre_filter(lzma_rust2::FilterType::Delta, 4);
    let mut out = Vec::new();
    let mut writer = lzma_rust2::XzWriter::new(&mut out, options).expect("an xz writer");
    std::io::Write::write_all(&mut writer, &payload).unwrap();
    writer.finish().expect("the xz stream finishes");

    assert_eq!(decode_all(&out).expect("the chain decodes"), payload);
}

/// Builds a skippable frame carrying `content`.
fn skippable_frame(content: &[u8]) -> Vec<u8> {
    let mut frame = 0x184D_2A50u32.to_le_bytes().to_vec();
    frame.extend_from_slice(&(content.len() as u32).to_le_bytes());
    frame.extend_from_slice(content);
    frame
}

/// Fully decodes `bytes` through [`decoder`], answering a refusal with the
/// decoder's own failure.
fn decode_all(bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
    let (_, mut reader) = decoder(bytes)?;
    let mut out = Vec::new();
    reader.read_to_end(&mut out).map_err(refused)?;
    Ok(out)
}

/// A source that serves `bytes` and then fails as a reset connection does.
pub(super) struct Reset<'a>(pub(super) &'a [u8]);

impl Read for Reset<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        self.0.read(buf)
    }
}

#[test]
fn a_failing_source_reaches_the_reader_as_itself() {
    // Each decoder fails the read its source failed, and what arrives is
    // the source's failure, unmarked: a caller that retries a transport
    // failure has to be able to see one, and not a corrupt stream.
    let gzip = ferroday_cage_testkit::compress::gzip(&[7u8; 4096]);
    let xz = xz_stream(Check::Crc32, &[Block::new(4096, b"payload")]);
    let zstd = ferroday_cage_testkit::compress::zstd(&[7u8; 4096]);
    for (codec, stream) in [("gzip", gzip), ("xz", xz), ("zstd", zstd)] {
        // Cut short of its end, so the decoder needs a read past the cut.
        let (_, mut reader) = decoder(Reset(&stream[..stream.len() / 2])).expect("the head reads");
        let err = reader
            .read_to_end(&mut Vec::new())
            .expect_err("the source fails");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "{codec}: {err}");
        let err = Refusal::of(err).expect_err("a source's failure is not a refusal");
        assert!(err.get_ref().is_none(), "{codec}: {err:?} is the OS's own");
    }
}

#[test]
fn a_read_after_a_failure_fails_again() {
    // A reader that meets a failure and reads on, as one that logs a failure
    // and carries on does, is told of it again. Each decoder left to itself
    // answers something: the end of the stream it has just refused, or the
    // compressed bytes as though it had decoded them.
    let mut checksum = ferroday_cage_testkit::compress::gzip(b"a member and its checksum");
    let at = checksum.len() - 8;
    checksum[at] ^= 0x01;
    let mut padding = xz_stream(Check::None, &[Block::new(4096, b"payload")]);
    let end = padding
        .windows(8)
        .position(|bytes| bytes == b"payload\0")
        .expect("the block's one chunk and its end marker");
    padding[end + 8] = 0x01;
    padding.extend_from_slice(&[0x55; 64]);
    let mut content = ferroday_cage_testkit::compress::zstd(b"a frame that states its checksum");
    *content.last_mut().unwrap() ^= 0x01;
    for (what, stream) in [("gzip", checksum), ("xz", padding), ("zstd", content)] {
        let (_, mut reader) = decoder(&stream[..]).expect("the head reads");
        let first = reader
            .read_to_end(&mut Vec::new())
            .expect_err("the stream is refused");
        assert!(Refusal::of(first).is_ok(), "{what}");
        for _ in 0..3 {
            let mut buf = [0u8; 64];
            let again = reader.read(&mut buf).expect_err(what);
            assert_ne!(again.kind(), io::ErrorKind::Interrupted, "{what}");
        }
    }

    // A source's own failure ends the stream as a refusal does, whatever the
    // source would have answered next.
    struct Fails(Vec<u8>, bool);
    impl Read for Fails {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.1 {
                buf.fill(0);
                return Ok(buf.len());
            }
            if self.0.is_empty() {
                self.1 = true;
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            let read = buf.len().min(self.0.len());
            buf[..read].copy_from_slice(&self.0[..read]);
            self.0.drain(..read);
            Ok(read)
        }
    }
    let zstd = ferroday_cage_testkit::compress::zstd(&[7u8; 4096]);
    let gzip = ferroday_cage_testkit::compress::gzip(&[7u8; 4096]);
    for stream in [zstd, gzip] {
        let cut = stream[..stream.len() / 2].to_vec();
        let (_, mut reader) = decoder(Fails(cut, false)).expect("the head reads");
        let err = reader
            .read_to_end(&mut Vec::new())
            .expect_err("the source fails");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        reader
            .read(&mut [0u8; 64])
            .expect_err("the stream has ended");
    }
}

/// The header of an xz stream whose blocks carry no check.
pub(super) fn unchecked_xz_header() -> Vec<u8> {
    let flags = [0x00u8, Check::None.id()];
    [&XZ_MAGIC[..], &flags, &crc32(&flags)].concat()
}

/// A block of a stream [`unchecked_xz_header`] opens whose LZMA2 stream is
/// its end marker alone, so that it decodes to nothing.
pub(super) fn empty_xz_block() -> Vec<u8> {
    let mut block = vec![0x02, 0x00, 0x21, 0x01, dictionary_property(4096), 0, 0, 0];
    block.extend_from_slice(&crc32(&block));
    block.extend_from_slice(&[0x00; 4]);
    block
}

/// A source that serves `head` and then `unit` over and over, counting what
/// is read of it, and ends once it has served `total` bytes: far more than any
/// bound a test sets, where an endless one would hold a decoder that has none.
struct Repeating {
    head: Vec<u8>,
    unit: Vec<u8>,
    total: usize,
    served: Rc<Cell<usize>>,
}

impl Read for Repeating {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let at = self.served.get();
        let read = buf.len().min(self.total - at);
        for (offset, slot) in buf[..read].iter_mut().enumerate() {
            let at = at + offset;
            *slot = match self.head.get(at) {
                Some(byte) => *byte,
                None => self.unit[(at - self.head.len()) % self.unit.len()],
            };
        }
        self.served.set(at + read);
        Ok(read)
    }
}

#[test]
fn what_decodes_to_nothing_is_bounded_in_every_format() {
    // Each of these decodes to nothing for as long as it lasts, so the one
    // read of the decoded stream that meets it does not return.
    const BOUND: u64 = 64 * 1024;
    let gzip_member = ferroday_cage_testkit::compress::gzip(b"payload");
    // A member's header, and then deflate's stored block of no bytes, which is
    // not the last.
    let gzip_header = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let stored_nothing = vec![0x00, 0x00, 0x00, 0xff, 0xff];
    let zstd_frame = ferroday_cage_testkit::compress::zstd(b"payload");
    let mut skips_the_rest = zstd_frame.clone();
    skips_the_rest.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    skips_the_rest.extend_from_slice(&u32::MAX.to_le_bytes());
    // A frame's header, and then a raw block of no bytes, which is not the last.
    let zstd_header = [&ZSTD_MAGIC[..], &[0x00, 0x00]].concat();
    let xz = xz_stream(Check::None, &[Block::new(4096, b"payload")]);
    let xz_header = unchecked_xz_header();
    let empty_block = empty_xz_block();
    // An index announcing far more records than any index holds.
    let mut index = xz_header.clone();
    index.push(0x00);
    index.extend_from_slice(&vli(1 << 60));
    for (what, head, unit) in [
        ("gzip padding", gzip_member.clone(), vec![0]),
        (
            "empty gzip members",
            gzip_member,
            ferroday_cage_testkit::compress::gzip(b""),
        ),
        ("empty deflate blocks", gzip_header, stored_nothing),
        (
            "skippable zstd frames",
            zstd_frame.clone(),
            skippable_frame(b"metadata"),
        ),
        ("a long skippable zstd frame", skips_the_rest, vec![0]),
        (
            "empty zstd frames",
            zstd_frame,
            zstd_frame_declaring(0x00, b""),
        ),
        ("empty zstd blocks", zstd_header, vec![0, 0, 0]),
        ("xz padding", xz.clone(), vec![0]),
        ("empty xz streams", xz, xz_stream(Check::None, &[])),
        ("empty xz blocks", xz_header, empty_block),
        ("an xz index", index, vec![0x01, 0x00]),
    ] {
        let served = Rc::new(Cell::new(0));
        let source = Repeating {
            head,
            unit,
            total: 16 * BOUND as usize,
            served: Rc::clone(&served),
        };
        let (_, mut reader) = decoder_within(BOUND, Box::new(source)).expect("the head reads");
        let err = reader
            .read_to_end(&mut Vec::new())
            .expect_err("the stream is refused");
        let refusal = Refusal::of(err).unwrap_or_else(|err| panic!("{what}: {err} is unmarked"));
        let cause = refusal.into_cause().to_string();
        assert!(cause.contains("decode to nothing"), "{what}: {cause}");
        // The bound, and the buffer the read that met it filled. An xz
        // file's count is of what its framing took, and its buffer reads
        // ahead of that from where the magic left it, so it is allowed the
        // magic too, and the few bytes its payload accounted for.
        const AHEAD: u64 = 64;
        assert!(
            served.get() as u64 <= BOUND + XZ_CHUNK as u64 + AHEAD,
            "{what}: {} bytes were read",
            served.get(),
        );
    }
}

#[test]
fn what_a_stream_decodes_to_accounts_for_what_is_read_of_it() {
    // A stream many times the bound long, of bytes that do not compress: what
    // is read of it is what it holds, and none of it counts, but for what a
    // decoder reads ahead of its output.
    const BOUND: u64 = 256 * 1024;
    let mut state = 1u32;
    let payload: Vec<u8> = (0..1 << 20)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    let frames: Vec<u8> = payload
        .chunks(1000)
        .flat_map(|chunk| zstd_frame_declaring(0x00, chunk))
        .collect();
    for (what, stream) in [
        ("gzip", ferroday_cage_testkit::compress::gzip(&payload)),
        ("xz", ferroday_cage_testkit::compress::xz(&payload)),
        ("zstd", frames),
    ] {
        assert!(stream.len() >= payload.len(), "{what} did not compress it");
        let (_, mut reader) = decoder_within(BOUND, Box::new(&stream[..])).expect("the head reads");
        let mut decoded = Vec::new();
        reader
            .read_to_end(&mut decoded)
            .unwrap_or_else(|err| panic!("{what}: {err:?}"));
        assert!(decoded == payload, "{what}");
    }

    // What an archiver leaves after the stream is under the bound in force:
    // the whole of the largest record bsdtar pads a compressed archive to.
    let mut padded = ferroday_cage_testkit::compress::gzip(&payload);
    padded.resize(padded.len() + (4 << 20), 0);
    assert!(decode_all(&padded).expect("padding is read past") == payload);
}

#[test]
fn inflating_tells_a_refused_stream_from_an_overlong_one() {
    // At the bound exactly the document is whole; one byte under it, the
    // same bytes are refused for their length, which nothing beneath them
    // caused; and a stream the decoder refuses carries the decoder's own
    // reason. A plain document is held to the bound as a compressed one is.
    let text = b"a document of thirty-two bytes!\n";
    let gzip = ferroday_cage_testkit::compress::gzip(text);
    for bytes in [&text[..], &gzip] {
        assert_eq!(inflate(bytes, 32).expect("at the bound"), text);
        assert!(matches!(inflate(bytes, 31), Err(Inflate::Overlong)));
    }
    let mut corrupt = gzip.clone();
    corrupt[12..20].fill(0xff);
    match inflate(&corrupt, 1024) {
        Err(Inflate::Undecodable(err)) => {
            assert!(Refusal::of(err).is_err(), "the cause is the decoder's own");
        }
        other => panic!("expected the decoder's refusal, got {other:?}"),
    }
}

#[test]
fn a_refusal_is_marked_as_the_decoders() {
    let mut corrupt = ferroday_cage_testkit::compress::zstd(b"a frame that states its checksum");
    *corrupt.last_mut().unwrap() ^= 0x01;
    let (_, mut reader) = decoder(&corrupt[..]).expect("the head reads");
    let err = reader.read_to_end(&mut Vec::new()).expect_err("refused");
    let refusal = Refusal::of(err).expect("the decoder's own refusal");
    assert_eq!(refusal.what(), "the zstd stream does not decode");
    assert!(
        refusal.into_cause().to_string().contains("checksum"),
        "the decoder's reason is the cause",
    );
}

#[test]
fn multi_frame_zstd_decodes_every_frame() {
    // Two concatenated frames, as `pzstd` emits: both must be decoded, not
    // just the first.
    let mut stream = ferroday_cage_testkit::compress::zstd(b"first frame ");
    stream.extend_from_slice(&ferroday_cage_testkit::compress::zstd(b"second frame"));
    assert_eq!(decode_all(&stream).unwrap(), b"first frame second frame");
}

#[test]
fn a_leading_skippable_frame_is_skipped() {
    // A skippable frame ahead of the data frame, the shape `pzstd` writes.
    let mut stream = skippable_frame(b"pzstd metadata here");
    stream.extend_from_slice(&ferroday_cage_testkit::compress::zstd(b"payload"));
    assert_eq!(decode_all(&stream).unwrap(), b"payload");
}

#[test]
fn many_skippable_frames_decode_in_linear_time() {
    // Each frame is peeked before it is decoded, and the peeked bytes are
    // put back in front of the source. Putting them back by wrapping the
    // source once per frame made every read pass through every earlier
    // frame's wrapper: a hundred thousand empty skippable frames, 800 KB of
    // input, took seconds in an optimized build and far longer here. One
    // source with one reusable buffer decodes them in a small fraction of
    // the bound below, which is generous so as to hold on a loaded machine.
    let mut stream = skippable_frame(b"").repeat(100_000);
    stream.extend_from_slice(&ferroday_cage_testkit::compress::zstd(b"payload"));
    let started = std::time::Instant::now();
    assert_eq!(decode_all(&stream).unwrap(), b"payload");
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(10),
        "100000 skippable frames took {took:?}",
    );
}

#[test]
fn frames_read_one_byte_at_a_time_still_decode() {
    // The frame walk peeks a header's worth of bytes and puts back what
    // it does not consume, and a source answering a byte per read gives it
    // the most chances to lose one. A small skippable frame, two data
    // frames, and a larger skippable frame between them.
    let mut stream = skippable_frame(b"xy");
    stream.extend_from_slice(&ferroday_cage_testkit::compress::zstd(b"first frame "));
    stream.extend_from_slice(&skippable_frame(&[7; 100]));
    stream.extend_from_slice(&ferroday_cage_testkit::compress::zstd(b"second frame"));
    assert_eq!(
        decode_one_byte_at_a_time(&stream).unwrap(),
        b"first frame second frame",
    );
}

/// The frame header descriptor's content-checksum flag.
const CONTENT_CHECKSUM_FLAG: u8 = 0x04;

#[test]
fn a_frame_whose_content_does_not_match_its_checksum_is_refused() {
    // A frame may end in a checksum of what it decodes to. The decoder
    // computes its own as it goes and compares nothing, so a corrupt
    // frame decodes to whatever the corruption makes of it unless the two
    // are compared here. Altering the stated checksum is the corruption
    // that leaves everything else about the frame intact.
    let frame = ferroday_cage_testkit::compress::zstd(b"a frame that states its checksum");
    assert_ne!(
        frame[4] & CONTENT_CHECKSUM_FLAG,
        0,
        "the fixture carries a checksum"
    );
    assert_eq!(
        decode_all(&frame).unwrap(),
        b"a frame that states its checksum",
    );

    let mut corrupt = frame.clone();
    *corrupt.last_mut().unwrap() ^= 0x01;
    let err = decode_all(&corrupt).expect_err("a checksum mismatch is refused");
    assert!(err.to_string().contains("checksum"), "{err}");

    // Every frame is held to its own, not only the last: a mismatch in
    // the first of two is refused as the second begins.
    corrupt.extend_from_slice(&frame);
    let err = decode_all(&corrupt).expect_err("an early frame's mismatch is refused");
    assert!(err.to_string().contains("checksum"), "{err}");
}

#[test]
fn a_small_skippable_frame_does_not_consume_the_next_frame() {
    // A skippable frame shorter than the header peek: the pushback path must
    // return the over-read bytes so the following data frame still decodes.
    let mut stream = skippable_frame(b"xy");
    stream.extend_from_slice(&ferroday_cage_testkit::compress::zstd(b"payload"));
    assert_eq!(decode_all(&stream).unwrap(), b"payload");
}

/// Window descriptor 0x90: exponent 18, mantissa 0, so a window of 2^28 --
/// twice [`MAX_ZSTD_WINDOW`], and well inside what the format allows, so it
/// is this provisioner's cap that refuses it and not zstd's own ceiling.
const OVER_CAP_WINDOW: u8 = 0x90;

#[test]
fn a_later_frames_window_is_also_capped() {
    // A valid first frame followed by a second frame whose header declares
    // a window over the cap: the per-frame cap must reject it, not only the
    // first frame's.
    let mut stream = ferroday_cage_testkit::compress::zstd(b"ok");
    stream.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x00, OVER_CAP_WINDOW]);
    let err = decode_all(&stream).unwrap_err();
    assert!(err.to_string().to_lowercase().contains("window"), "{err}");
}

/// A zstd frame declaring the window `descriptor` encodes, holding
/// `data` in one raw block.
///
/// Built by hand because the encoder chooses its own window, and these
/// fixtures are about the one the header declares.
fn zstd_frame_declaring(descriptor: u8, data: &[u8]) -> Vec<u8> {
    // No checksum, no dictionary, no content size, and not a single
    // segment, so the window descriptor is present and is the only bound.
    let mut frame = ZSTD_MAGIC.to_vec();
    frame.extend_from_slice(&[0x00, descriptor]);
    // A raw block, and the last: its size, then its type, then the flag.
    let block = ((data.len() as u32) << 3) | 1;
    frame.extend_from_slice(&block.to_le_bytes()[..3]);
    frame.extend_from_slice(data);
    frame
}

#[test]
fn an_oversized_zstd_window_is_refused() {
    // A frame declaring a window over the cap: the decoder refuses it from
    // the header, before any of the frame is decoded.
    let err = decode_all(&zstd_frame_declaring(OVER_CAP_WINDOW, b"payload"))
        .expect_err("an oversized window is refused");
    assert!(err.to_string().to_lowercase().contains("window"), "{err}");
}

#[test]
fn a_window_of_exactly_the_cap_is_admitted() {
    // Window descriptor 0x88: exponent 17, mantissa 0, so a window of
    // exactly 2^27 -- [`MAX_ZSTD_WINDOW`]. The decoder's own default bound
    // is lower than that, so this fails the moment the cap stops being set
    // explicitly, which is the regression the cap exists to prevent.
    assert_eq!(MAX_ZSTD_WINDOW, 1 << 27, "the descriptor encodes the cap");
    assert_eq!(
        decode_all(&zstd_frame_declaring(0x88, b"payload")).expect("a window at the cap"),
        b"payload",
    );
}

#[test]
fn a_zstd_stream_of_skippable_frames_alone_is_refused() {
    // The magic says zstd, and no frame carries anything: a stream with no
    // data frame is refused at its first read rather than read as empty.
    let err = decode_all(&skippable_frame(b"metadata")).expect_err("no frame");
    assert!(err.to_string().contains("no frame"), "{err}");
}

/// Fully decodes `bytes` as an LZMA stream through [`lzma`], answering a
/// refusal with the decoder's own failure.
fn decode_lzma(bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
    let mut out = Vec::new();
    lzma(bytes).read_to_end(&mut out).map_err(refused)?;
    Ok(out)
}

/// `stream`, an LZMA stream, with its header declaring `dictionary` bytes.
///
/// The decoder sizes its dictionary from the header alone, and a stream
/// written with a smaller one decodes the same under a larger, so this is
/// a real stream declaring whatever a test needs.
fn declaring_dictionary(mut stream: Vec<u8>, dictionary: u32) -> Vec<u8> {
    stream[1..5].copy_from_slice(&dictionary.to_le_bytes());
    stream
}

#[test]
fn an_lzma_stream_decodes_and_is_never_sniffed() {
    // The shape `xz --format=lzma` writes: unknown size, closed by the end
    // marker. Through `decoder` the same bytes are no compression it
    // recognizes, since the format has no magic.
    let data = tar_of("file", b"one\n");
    let stream = ferroday_cage_testkit::compress::lzma(&data);
    assert_eq!(decode_lzma(&stream).expect("the stream decodes"), data);
    assert_eq!(Codec::of(&stream), Codec::Plain);
    assert_eq!(
        decode_lzma_one_byte_at_a_time(&stream).expect("a byte at a time"),
        data,
    );
}

/// Fully decodes `bytes` as an LZMA stream, read from a source that
/// answers one byte at a time.
fn decode_lzma_one_byte_at_a_time(bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
    let mut out = Vec::new();
    lzma(OneByte(bytes))
        .read_to_end(&mut out)
        .map_err(refused)?;
    Ok(out)
}

#[test]
fn an_lzma_stream_of_known_size_decodes_with_or_without_its_end_marker() {
    // As `xz` 5.8.4 reads both: a header stating the size over a stream
    // that stops there, and over one that carries the end marker too.
    let data = tar_of("file", b"one\n");
    let mut sized = Vec::new();
    let mut writer = lzma_rust2::LzmaWriter::new_use_header(
        &mut sized,
        &lzma_rust2::LzmaOptions::with_preset(1),
        Some(data.len() as u64),
    )
    .expect("an lzma writer");
    std::io::Write::write_all(&mut writer, &data).expect("the stream is written");
    writer.finish().expect("the stream closes");
    assert_eq!(decode_lzma(&sized).expect("no end marker"), data);

    let mut marked = ferroday_cage_testkit::compress::lzma(&data);
    marked[5..13].copy_from_slice(&(data.len() as u64).to_le_bytes());
    assert_eq!(decode_lzma(&marked).expect("an end marker"), data);

    // A size the stream does not reach, or passes, is refused.
    for stated in [data.len() as u64 / 2, data.len() as u64 * 2] {
        let mut wrong = ferroday_cage_testkit::compress::lzma(&data);
        wrong[5..13].copy_from_slice(&stated.to_le_bytes());
        decode_lzma(&wrong).expect_err("the size is not the stream's");
    }
}

#[test]
fn bytes_after_an_lzma_stream_are_refused() {
    // Each makes `xz --format=lzma -d` 5.8.4 report the data as corrupt.
    // A second stream is the case that matters: a reader that stopped at
    // the first would hand on a prefix of the archive, which the tar
    // reader can accept without a terminator.
    let first = ferroday_cage_testkit::compress::lzma(&tar_of("first", b"one\n"));
    let second = ferroday_cage_testkit::compress::lzma(&tar_of("second", b"two\n"));
    let mut sized = Vec::new();
    let mut writer = lzma_rust2::LzmaWriter::new_use_header(
        &mut sized,
        &lzma_rust2::LzmaOptions::with_preset(1),
        Some(4),
    )
    .expect("an lzma writer");
    std::io::Write::write_all(&mut writer, b"four").expect("the stream is written");
    writer.finish().expect("the stream closes");
    for (case, stream) in [
        ("a second stream", [&first[..], &second].concat()),
        ("junk", [&first[..], b"JUNK"].concat()),
        ("zeros", [&first[..], &[0u8; 16]].concat()),
        ("one byte after a sized stream", [&sized[..], &[0]].concat()),
    ] {
        let err = decode_lzma(&stream).expect_err(case);
        assert!(err.to_string().contains("bytes follow"), "{case}: {err}");
        let err = decode_lzma_one_byte_at_a_time(&stream).expect_err(case);
        assert!(err.to_string().contains("bytes follow"), "{case}: {err}");
    }
}

#[test]
fn an_lzma_dictionary_is_capped_as_an_xz_one_is() {
    // Refused from the header, before anything is decoded or allocated.
    // At the cap the stream decodes, which is what the budget's slack over
    // [`MAX_LZMA_DICTIONARY`] buys for this decoder's own tables too.
    let stream = ferroday_cage_testkit::compress::lzma(b"payload");
    for dictionary in [256 * MIB as u32, u32::MAX - 15] {
        let err = decode_lzma(&declaring_dictionary(stream.clone(), dictionary))
            .expect_err("an over-budget dictionary is refused");
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory, "{err}");
        assert!(
            err.to_string()
                .contains("an lzma decode is capped at 128 MiB"),
            "{err}"
        );
        assert!(err.to_string().contains("mem_limit_kb"), "{err}");
    }
    let at_cap = declaring_dictionary(stream, MAX_LZMA_DICTIONARY as u32);
    assert_eq!(
        decode_lzma(&at_cap).expect("the cap is admitted"),
        b"payload"
    );
}

#[test]
fn an_lzma_header_liblzma_refuses_is_refused() {
    // `lc` 4 and `lp` 1, which the properties byte spells and liblzma
    // refuses as a format it does not recognize.
    let mut stream = ferroday_cage_testkit::compress::lzma(b"payload");
    stream[0] = (2 * 5 + 1) * 9 + 4;
    let err = decode_lzma(&stream).expect_err("lc + lp past 4 is refused");
    assert!(err.to_string().contains("literal context"), "{err}");
}

#[test]
fn a_truncated_lzma_stream_is_refused_rather_than_decoded_short() {
    // Every prefix, the header's own included, and the empty stream.
    let stream = ferroday_cage_testkit::compress::lzma(&tar_of("file", b"one\n"));
    for cut in 0..stream.len() {
        match decode_lzma(&stream[..cut]) {
            Ok(decoded) => panic!("cut at {cut}: decoded {} bytes", decoded.len()),
            Err(err) => assert_ne!(err.kind(), io::ErrorKind::OutOfMemory, "cut at {cut}"),
        }
    }
}

#[test]
fn an_lzma_stream_answers_an_empty_read_and_its_source_failure_as_the_others_do() {
    let data = tar_of("file", b"one\n");
    let stream = ferroday_cage_testkit::compress::lzma(&data);
    let mut reader = lzma(&stream[..]);
    assert_eq!(reader.read(&mut []).expect("an empty read first"), 0);
    let mut first = [0u8; 4];
    reader.read_exact(&mut first).expect("the stream starts");
    assert_eq!(reader.read(&mut []).expect("an empty read mid-stream"), 0);
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).expect("the stream continues");
    assert_eq!([&first[..], &rest].concat(), data);

    for cut in [4, stream.len() / 2] {
        let err = lzma(Reset(&stream[..cut]))
            .read_to_end(&mut Vec::new())
            .expect_err("the source fails");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "{cut}: {err}");
        let err = Refusal::of(err).expect_err("a source's failure is not a refusal");
        assert!(err.get_ref().is_none(), "{cut}: {err:?} is the OS's own");
    }

    let err = lzma(&b"not lzma at all, nor anything else"[..])
        .read_to_end(&mut Vec::new())
        .expect_err("refused");
    let refusal = Refusal::of(err).expect("the decoder's own refusal");
    assert_eq!(refusal.what(), "the lzma stream does not decode");
}

#[test]
fn what_was_read_of_a_stream_is_read_again_in_front_of_the_rest() {
    let mut whole = Vec::new();
    Reread::new(b"the front, ".to_vec())
        .chain(&b"and the rest"[..])
        .read_to_end(&mut whole)
        .expect("both read");
    assert_eq!(whole, b"the front, and the rest");
    // A front of nothing is the rest alone, and a spent one reads as ended.
    let mut front = Reread::new(Vec::new());
    assert_eq!(front.read(&mut [0; 4]).expect("it reads"), 0);
    let mut front = Reread::new(b"ab".to_vec());
    let mut buf = [0; 4];
    assert_eq!(front.read(&mut buf).expect("it reads"), 2);
    assert_eq!(front.read(&mut buf).expect("it reads"), 0);
}

#[test]
fn only_an_xz_file_of_several_blocks_opens_with_a_plan_to_decode_it_apart() {
    let payload: Vec<u8> = (0..64 * 1024u32).flat_map(u32::to_le_bytes).collect();
    let several = ferroday_cage_testkit::compress::xz_blocks(&payload, 16 * 1024);
    let one = ferroday_cage_testkit::compress::xz(&payload);
    let gzip = ferroday_cage_testkit::compress::gzip(&payload);

    // Whatever is read of a stream is handed back to be read again, and with
    // the rest it is the stream.
    let opened = |stream: &[u8], concurrency| {
        let mut rest = stream;
        let (read, plan) = opening(&mut rest, concurrency).expect("a slice reads");
        assert!([&read[..], rest].concat() == stream);
        (read.len(), plan)
    };

    // No more than its magic is read of a stream that is no xz file.
    let (read, plan) = opened(&gzip, Some(4));
    assert!(plan.is_none());
    assert_eq!(read, MAGIC_LEN);
    assert_eq!(opened(b"xz", Some(4)).0, 2, "a stream shorter than a magic");

    // Nor of an xz file whose caller asked for one thread.
    let (read, plan) = opened(&several, Some(1));
    assert!(plan.is_none());
    assert_eq!(read, MAGIC_LEN);

    assert!(opened(&one, Some(4)).1.is_none(), "one block");
    // A plan is made where the host has the memory for one, which a host that
    // runs this suite has.
    assert!(opened(&several, Some(4)).1.is_some(), "several blocks");
}
