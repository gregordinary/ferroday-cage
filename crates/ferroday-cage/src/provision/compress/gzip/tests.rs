use std::io::BufReader;

use super::*;
use ferroday_cage_testkit::compress::{crc32, gzip, gzip_at};

/// `count` bytes of a linear congruential sequence from `state`: the same on
/// every run, and nothing a compressor can shrink.
fn noise(count: usize, mut state: u32) -> Vec<u8> {
    (0..count)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

/// Everything `source`'s first member decodes to, and what is left of
/// `source` after it.
fn decode(source: &[u8]) -> io::Result<(Vec<u8>, &[u8])> {
    let mut member = Member::new(source);
    let mut decoded = Vec::new();
    member.read_to_end(&mut decoded)?;
    Ok((decoded, member.into_inner()))
}

/// A member of `data` whose header carries every optional field: the text
/// flag, an extra field, a file name, a comment, and a header CRC.
fn member_with_every_field(data: &[u8]) -> Vec<u8> {
    let plain = gzip(data);
    let mut header = plain[..FIXED_HEADER].to_vec();
    header[3] = FTEXT | FEXTRA | FNAME | FCOMMENT | FHCRC;
    let extra = b"Ab\x04\x00what";
    header.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    header.extend_from_slice(extra);
    header.extend_from_slice(b"archive.tar\0");
    header.extend_from_slice(b"a comment\0");
    let check = crc32(&header) as u16;
    header.extend_from_slice(&check.to_le_bytes());
    [&header[..], &plain[FIXED_HEADER..]].concat()
}

#[test]
fn the_crc_is_the_one_gzip_states() {
    // The check value every CRC-32/ISO-HDLC implementation is held to.
    let mut crc = Crc32::new();
    crc.update(b"123456789");
    assert_eq!(crc.sum(), 0xcbf4_3926);

    // Every length around the eight-byte stride, and one far past it, agree
    // with another implementation, whole and in pieces.
    let bytes = noise(1 << 20, 3);
    for length in (0..40).chain([4096, 1 << 20]) {
        let mut crc = Crc32::new();
        crc.update(&bytes[..length]);
        assert_eq!(crc.sum(), crc32(&bytes[..length]), "{length}");
    }
    let mut pieces = Crc32::new();
    for piece in bytes.chunks(4093) {
        pieces.update(piece);
    }
    assert_eq!(pieces.sum(), crc32(&bytes));
}

#[test]
fn a_member_decodes_and_leaves_its_source_just_past_it() {
    // Members another encoder made, at every level, and of data that
    // compresses and data that does not.
    for data in [
        Vec::new(),
        b"a short document\n".to_vec(),
        noise(300_000, 1),
    ] {
        for level in 0..=9 {
            let stream = [&gzip_at(&data, level)[..], b"what follows"].concat();
            let (decoded, rest) = decode(&stream).expect("the member decodes");
            assert!(decoded == data, "level {level}, {} bytes", data.len());
            assert_eq!(rest, b"what follows", "level {level}");
        }
    }

    // However the source is buffered, the member ends where it ends.
    let data = noise(70_000, 2);
    let stream = [&gzip(&data)[..], b"next"].concat();
    for capacity in [1, 7, 4096] {
        let mut member = Member::new(BufReader::with_capacity(capacity, &stream[..]));
        let mut decoded = Vec::new();
        member
            .read_to_end(&mut decoded)
            .expect("the member decodes");
        assert!(decoded == data, "{capacity}");
        let mut rest = Vec::new();
        member.into_inner().read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"next", "{capacity}");
    }
}

#[test]
fn every_optional_header_field_is_read_past() {
    let data = b"a member whose header says everything it can\n";
    let member = member_with_every_field(data);
    let (decoded, rest) = decode(&member).expect("the member decodes");
    assert_eq!(decoded, data);
    assert!(rest.is_empty());

    // An extra field's bytes are counted, not searched: a zero inside it is
    // part of it.
    assert!(member.windows(4).any(|bytes| bytes == b"\x04\x00wh"));
}

#[test]
fn a_header_gzip_refuses_is_refused() {
    let data = b"payload";
    let member = member_with_every_field(data);
    let check_at = member.len() - (gzip(data).len() - FIXED_HEADER) - 2;
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut magic = gzip(data);
    magic[1] = 0x8c;
    cases.push(("magic", magic));
    let mut method = gzip(data);
    method[2] = 7;
    cases.push(("compression method", method));
    for flag in [0x20, 0x40, 0x80] {
        let mut reserved = gzip(data);
        reserved[3] |= flag;
        cases.push(("reserved flag", reserved));
    }
    let mut check = member.clone();
    check[check_at] ^= 0x01;
    cases.push(("header checksum", check));
    for (what, stream) in cases {
        let err = decode(&stream).expect_err(what);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{what}: {err}");
    }
}

#[test]
fn a_member_whose_data_differs_from_its_trailer_is_refused() {
    let data = noise(5000, 4);
    let member = gzip(&data);
    let crc_at = member.len() - TRAILER;
    let mut checksum = member.clone();
    checksum[crc_at] ^= 0x01;
    let mut length = member.clone();
    length[crc_at + 4] ^= 0x01;
    for (what, stream, says) in [
        ("checksum", checksum, "checksum"),
        ("length", length, "length"),
    ] {
        let err = decode(&stream).expect_err(what);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{what}");
        assert!(err.to_string().contains(says), "{what}: {err}");
    }
}

#[test]
fn a_member_cut_short_anywhere_is_refused_as_cut_short() {
    let member = member_with_every_field(&noise(3000, 5));
    for cut in 0..member.len() {
        let err = decode(&member[..cut]).expect_err("a cut member is refused");
        assert_eq!(
            err.kind(),
            io::ErrorKind::UnexpectedEof,
            "cut at {cut}: {err}"
        );
    }
    decode(&member).expect("the whole member decodes");
}

#[test]
fn corrupt_compressed_data_is_refused() {
    // A deflate block whose type is the reserved fourth.
    let mut member = gzip(b"payload");
    member[FIXED_HEADER] |= 0x06;
    let err = decode(&member).expect_err("a reserved block type is refused");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
}

#[test]
fn a_read_after_a_refusal_fails_again() {
    let mut member = gzip(b"a member and its checksum");
    let at = member.len() - TRAILER;
    member[at] ^= 0x01;
    let mut decoder = Member::new(&member[..]);
    decoder
        .read_to_end(&mut Vec::new())
        .expect_err("the checksum is refused");
    for _ in 0..3 {
        decoder
            .read(&mut [0u8; 64])
            .expect_err("the member has ended");
    }
}

/// A source that fails every other read as interrupted, and serves one byte
/// at a time in between, counting the interruptions.
struct Interrupting<'a> {
    bytes: &'a [u8],
    interrupt: bool,
    interruptions: usize,
}

impl Read for Interrupting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            self.interruptions += 1;
            return Err(io::ErrorKind::Interrupted.into());
        }
        let read = buf.len().min(self.bytes.len()).min(1);
        buf[..read].copy_from_slice(&self.bytes[..read]);
        self.bytes = &self.bytes[read..];
        Ok(read)
    }
}

#[test]
fn an_interrupted_read_resumes_where_it_stopped() {
    // Each read of the source is interrupted once before it serves a byte, so
    // every part of the member, each header field included, is interrupted
    // part way and read on from where it was.
    let data = noise(2000, 6);
    let member = member_with_every_field(&data);
    let source = Interrupting {
        bytes: &member,
        interrupt: false,
        interruptions: 0,
    };
    let mut decoder = Member::new(BufReader::with_capacity(1, source));
    let mut decoded = Vec::new();
    let mut buf = [0u8; 100];
    loop {
        match decoder.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => decoded.extend_from_slice(&buf[..read]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => panic!("{err}"),
        }
    }
    assert!(decoded == data);
    let source = decoder.into_inner().into_inner();
    assert!(
        source.interruptions >= member.len(),
        "{}",
        source.interruptions
    );
}

#[test]
fn a_failing_source_is_passed_through_and_read_on_from() {
    // A source failure is the source's, and leaves the member where it was.
    struct Once<'a>(&'a [u8], bool);
    impl Read for Once<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.1 && self.0.len() < 100 {
                self.1 = true;
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            let read = buf.len().min(self.0.len()).min(37);
            buf[..read].copy_from_slice(&self.0[..read]);
            self.0 = &self.0[read..];
            Ok(read)
        }
    }
    let data = noise(4000, 7);
    let member = gzip(&data);
    let mut decoder = Member::new(BufReader::with_capacity(37, Once(&member, false)));
    let mut decoded = Vec::new();
    let err = decoder
        .read_to_end(&mut decoded)
        .expect_err("the source fails once");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    decoder
        .read_to_end(&mut decoded)
        .expect("the member reads on");
    assert!(decoded == data);
}

#[cfg(feature = "debian")]
mod encoding {
    use super::*;
    use ferroday_cage_testkit::hex::sha256_hex;

    /// A package index of `stanzas` stanzas, the kind of document the
    /// library compresses.
    fn index(stanzas: usize) -> Vec<u8> {
        let mut out = String::new();
        let mut state = 7u32;
        for i in 0..stanzas {
            let mut digest = String::new();
            for _ in 0..32 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                digest.push_str(&format!("{:02x}", (state >> 24) as u8));
            }
            out.push_str(&format!(
                "Package: tool-{i}\nVersion: 1.{i}\nArchitecture: amd64\n\
                 Filename: pool/main/t/tool-{i}_1.{i}_amd64.deb\nSize: {}\n\
                 SHA256: {digest}\n\n",
                i * 977,
            ));
        }
        out.into_bytes()
    }

    #[test]
    fn an_encoded_member_is_byte_for_byte_the_one_recorded() {
        // Recorded from `flate2` 1.1.11's gzip writer over `miniz_oxide`
        // 0.9.1, written to and then finished, at each level. A different
        // digest here is a different published `Packages.gz` for the same
        // packages.
        let inputs = [
            ("empty", Vec::new()),
            ("short", b"a document of thirty-two bytes!\n".to_vec()),
            ("index", index(2000)),
            ("noise", noise(100 * 1024, 1)),
        ];
        let recorded = [
            (
                "empty",
                0,
                23,
                "81da0491c5af5635831f6a3febb5d9bfd66987ba3ecc42e58dc3d80938c25705",
            ),
            (
                "empty",
                1,
                20,
                "458c5a203299dd326aa747fee1bbc7709bfbd560507d1603459d9f7d9eb6be76",
            ),
            (
                "empty",
                6,
                20,
                "ac73670af3abed54ac6fb4695131f4099be9fbe39d6076c5d0264a6bbdae9d83",
            ),
            (
                "empty",
                9,
                20,
                "9ceffb7310338057cfe71a4ae1e2c98d2c485d81cdef906532a801f457a38d64",
            ),
            (
                "short",
                0,
                55,
                "f6f7b08402a603698eeb5cc99fa42e226d70e4e3f91470ccd0560148c9ffc738",
            ),
            (
                "short",
                1,
                52,
                "c18cbf8017e2010fddea0f70daaa542c7df0162788753901eab607b45269539c",
            ),
            (
                "short",
                6,
                52,
                "c76a4b3d7e1c977500fde6ac9f227ed3057c7e97cb3827b4744a40e7e12a1cf3",
            ),
            (
                "short",
                9,
                52,
                "0b8c7abcbfcc45733f60e5279ed04c1508f56dfe5494d118fd68787a2c1c4656",
            ),
            (
                "index",
                0,
                378_496,
                "4b465f649659c44e574c938fd38b14a70e5f46643add250a19a9fb6d308d62e3",
            ),
            (
                "index",
                1,
                115_994,
                "20be68320a7ef4e519bf0bccabbab776875aba7bdf15c069e6aee93049035e83",
            ),
            (
                "index",
                6,
                119_252,
                "d883c987b7e61f0b27dc81ecd52de1f7c4ef66b6860b019e070d771001202ca7",
            ),
            (
                "index",
                9,
                119_247,
                "471fe4c40ae769e36418fd4bca9b53fcc03a46113f76edd6ae77d7dd3b73bb3a",
            ),
            (
                "noise",
                0,
                102_438,
                "83d81eaebdfef8f1473e6584d2c30cb12ca479d61c257e671af4b57c9144a1e4",
            ),
            (
                "noise",
                1,
                102_521,
                "c4a35847df97a752b894dcf8ff7e5c24514357e377d0e03d29b0b14344747ed0",
            ),
            (
                "noise",
                6,
                102_438,
                "fc04365d0791a968b419c7f0d6d5a2501d3c9175ed6bce70ce52c95a7128d89a",
            ),
            (
                "noise",
                9,
                102_438,
                "fab9d6256081dfac8029d25f91b6670684a85e88482d1a344fc1479a0e93511c",
            ),
        ];
        for (name, level, length, digest) in recorded {
            let (_, data) = inputs
                .iter()
                .find(|(input, _)| *input == name)
                .expect("a recorded input");
            let encoded = encode(data, level);
            assert_eq!(encoded.len(), length, "{name} at {level}");
            assert_eq!(sha256_hex(&encoded), digest, "{name} at {level}");
            let (decoded, rest) = decode(&encoded).expect("the member decodes");
            assert!(decoded == *data && rest.is_empty(), "{name} at {level}");
        }

        // The header, in full: no optional field, no time, the extra flags
        // naming gzip's default level, and an unknown system.
        let short = encode(b"a document of thirty-two bytes!\n", 6);
        assert_eq!(
            short[..FIXED_HEADER],
            [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]
        );
    }
}
