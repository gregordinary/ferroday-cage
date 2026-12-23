use std::time::Duration;

use super::client::{CONNECTION_ID, crypto, datagrams, initial};
use super::protection::{Keys, Side};
use super::*;
use crate::netstack::policy::DestinationRule;

/// RFC 9001's sample client Initial, QUIC version 1, a ClientHello for
/// `example.com`.
const V1_CLIENT: &[u8] = include_bytes!("../../../tests/fixtures/quic/rfc9001-client-initial.bin");

/// RFC 9369's, QUIC version 2, the same ClientHello.
const V2_CLIENT: &[u8] = include_bytes!("../../../tests/fixtures/quic/rfc9369-client-initial.bin");

/// A ClientHello for `example.com` 1,583 bytes long, a post-quantum key share
/// among its own, which a client sends in two Initials.
const LONG_HELLO: &[u8] = include_bytes!("../../../tests/fixtures/client-hello/node-24.18.bin");

/// The CRYPTO frame the sample client Initials carry, which the samples pad
/// to a payload of 1,162 bytes.
const CLIENT_FRAMES: &str = "\
060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868\
04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578\
616d706c652e636f6dff01000100000a00080006001d00170018001000070005\
04616c706e000500050100000000003300260024001d00209370b2c9caa47fba\
baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400\
0d0010000e0403050306030203080408050806002d00020101001c0002400100\
3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000\
75300901100f088394c8f03e51570806048000ffff";

/// The sample server Initials' payload, an ACK and a CRYPTO frame, and the
/// samples' headers and packets.
const SERVER_PAYLOAD: &str = "\
02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739\
88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94\
0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00\
020304";
const V1_SERVER: &str = "\
cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a\
5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3\
dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84\
022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4\
2158407dd074ee";
const V2_SERVER: &str = "\
dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698\
baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17\
f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2\
c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca8\
4bed8521e2e140";

/// The bytes `text` spells in hexadecimal.
fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
        .collect()
}

/// The sample client Initials' payload, their CRYPTO frame padded.
fn client_payload() -> Vec<u8> {
    let mut payload = hex(CLIENT_FRAMES);
    payload.resize(1162, PADDING);
    payload
}

/// The handshake bytes of a ClientHello fixture, its record's header off.
fn handshake(record: &[u8]) -> &[u8] {
    &record[5..]
}

/// What a reader asks of the rules, and what it answers: the servers each
/// ClientHello asked for, and the outcome of each datagram in turn.
#[derive(Debug, Default)]
struct Run {
    asked: Vec<Vec<Host>>,
    outcomes: Vec<Offered>,
}

/// Offers `datagrams` in turn to `reader`, whose rules refuse `denied`, at
/// `now`.
fn offer_all(reader: &mut QuicReader, datagrams: &[&[u8]], denied: Option<&str>) -> Run {
    let mut run = Run::default();
    for datagram in datagrams {
        let outcome = reader.offer(
            datagram,
            |hosts| {
                run.asked.push(hosts.to_vec());
                match (denied, hosts) {
                    (Some(denied), [Host::Name(name)]) if name == denied => {
                        Err(FlowRefusal::ServerNameDenied {
                            name: name.clone(),
                            rule: denied.parse::<DestinationRule>().unwrap(),
                        })
                    }
                    _ => Ok(()),
                }
            },
            Instant::now(),
        );
        run.outcomes.push(outcome);
    }
    run
}

/// The server `example.com`, as a ClientHello names it.
fn example() -> Vec<Host> {
    vec![Host::Name("example.com".to_string())]
}

#[test]
fn each_version_seals_an_initial_as_its_rfc_does() {
    // RFC 9001's and RFC 9369's samples, both sides: the keys each version's
    // salt and labels derive, the AEAD, and the header protection.
    for (version, header, packet) in [
        (
            Version::V1,
            "c300000001088394c8f03e5157080000449e00000002",
            V1_CLIENT,
        ),
        (
            Version::V2,
            "d36b3343cf088394c8f03e5157080000449e00000002",
            V2_CLIENT,
        ),
    ] {
        let keys = Keys::initial(version, &CONNECTION_ID, Side::Client);
        assert_eq!(keys.seal(&hex(header), 2, &client_payload()), packet);
    }
    for (version, header, packet) in [
        (
            Version::V1,
            "c1000000010008f067a5502a4262b50040750001",
            V1_SERVER,
        ),
        (
            Version::V2,
            "d16b3343cf0008f067a5502a4262b50040750001",
            V2_SERVER,
        ),
    ] {
        let keys = Keys::initial(version, &CONNECTION_ID, Side::Server);
        assert_eq!(
            keys.seal(&hex(header), 1, &hex(SERVER_PAYLOAD)),
            hex(packet)
        );
    }
}

#[test]
fn each_versions_sample_initial_opens_to_its_frames() {
    for packet in [V1_CLIENT, V2_CLIENT] {
        let Ok(Packet::Initial(header)) = super::packet(packet) else {
            panic!("the sample is an Initial");
        };
        assert_eq!(header.destination, CONNECTION_ID);
        assert_eq!(header.source, b"");
        assert_eq!((header.number_at, header.length), (18, 1200));
        let keys = Keys::initial(header.version, header.destination, Side::Client);
        let opened = keys
            .open(packet, header.number_at, None)
            .expect("the sample opens");
        assert_eq!(opened.number, 2);
        assert_eq!(opened.payload, client_payload());
    }
    // The server's keys open nothing a client sealed.
    let keys = Keys::initial(Version::V1, &CONNECTION_ID, Side::Server);
    assert!(keys.open(V1_CLIENT, 18, None).is_none());
}

#[test]
fn a_clienthello_in_one_initial_is_read_for_its_server() {
    for packet in [V1_CLIENT, V2_CLIENT] {
        let run = offer_all(&mut QuicReader::new(), &[packet], None);
        assert_eq!(run.asked, [example()]);
        assert!(matches!(run.outcomes[..], [Offered::Carry]), "{run:?}");
    }
    // Coalesced with what a receiver discards behind it, as a client may pad.
    let mut padded = V1_CLIENT.to_vec();
    padded.extend_from_slice(&[0; 64]);
    let run = offer_all(&mut QuicReader::new(), &[&padded], None);
    assert_eq!(run.asked, [example()]);
}

#[test]
fn a_server_the_rules_refuse_is_answered_with_a_connection_close() {
    let mut reader = QuicReader::new();
    let run = offer_all(&mut reader, &[V1_CLIENT, V1_CLIENT], Some("example.com"));
    let [first, again] = &run.outcomes[..] else {
        panic!("two outcomes");
    };
    let Offered::Refused {
        refusal: FlowRefusal::ServerNameDenied { name, .. },
        answer: Some(answer),
    } = first
    else {
        panic!("refused: {first:?}");
    };
    assert_eq!(name, "example.com");
    // A retransmission is dropped unread, and answered again.
    assert!(
        matches!(again, Offered::Dropped { answer: Some(again) } if again == answer),
        "{again:?}"
    );
    assert_eq!(
        run.asked.len(),
        1,
        "the retransmission is not decided again"
    );

    // The answer is a server Initial, addressed to the client's empty
    // connection ID, which the server's keys of the client's first open.
    let Ok(Packet::Initial(header)) = super::packet(answer) else {
        panic!("the answer is an Initial");
    };
    assert_eq!(header.destination, b"");
    assert_eq!(header.source, CONNECTION_ID);
    assert_eq!(header.length, answer.len());
    let keys = Keys::initial(Version::V1, &CONNECTION_ID, Side::Server);
    let opened = keys
        .open(answer, header.number_at, None)
        .expect("the client opens the answer");
    assert_eq!(opened.number, 0);
    let mut frame = Cursor(&opened.payload);
    assert_eq!(frame.byte(), Some(CONNECTION_CLOSE));
    // The crypto error carrying TLS's `unrecognized_name`, of a CRYPTO frame.
    assert_eq!(frame.varint(), Some(0x0100 + 112));
    assert_eq!(frame.varint(), Some(u64::from(CRYPTO)));
    let reason = frame.vector_varint().expect("a reason");
    assert!(frame.is_empty());
    assert!(
        reason.starts_with(b"refused by the sandbox's network stack: "),
        "{}",
        String::from_utf8_lossy(reason)
    );
}

#[test]
fn a_clienthello_split_and_reordered_is_held_until_whole() {
    let hello = handshake(LONG_HELLO);
    for order in 0..6 {
        for size in [7, 200, 1100] {
            let datagrams = datagrams(hello, size, order);
            assert_eq!(datagrams.len(), 2);
            let mut reader = QuicReader::new();
            let held = reader.offer(&datagrams[0], |_| panic!("decided early"), Instant::now());
            assert!(matches!(held, Offered::Held), "{held:?}");
            let run = offer_all(&mut reader, &[&datagrams[1]], None);
            assert_eq!(run.asked, [example()]);
            let [Offered::Release(released)] = &run.outcomes[..] else {
                panic!("released: {run:?}");
            };
            // Forwarded in the order they came.
            let released: Vec<&[u8]> = released.iter().map(|datagram| &**datagram).collect();
            assert_eq!(released, [&datagrams[0][..], &datagrams[1][..]]);
            // Nothing is held behind them.
            let next = offer_all(&mut reader, &[b"after"], None);
            assert!(matches!(next.outcomes[..], [Offered::Carry]), "{next:?}");
        }
    }
}

#[test]
fn a_datagram_behind_an_unfinished_clienthello_waits_with_it() {
    let datagrams = datagrams(handshake(LONG_HELLO), 1100, 0);
    let mut reader = QuicReader::new();
    let run = offer_all(
        &mut reader,
        &[&datagrams[0], b"not quic", &datagrams[1]],
        None,
    );
    assert!(
        matches!(run.outcomes[..2], [Offered::Held, Offered::Held]),
        "{run:?}"
    );
    let Offered::Release(released) = &run.outcomes[2] else {
        panic!("released: {run:?}");
    };
    assert_eq!(&*released[1], b"not quic");
}

#[test]
fn what_holds_no_initial_the_stack_reads_is_carried() {
    let mut other_version = V1_CLIENT.to_vec();
    other_version[1..5].copy_from_slice(&0xff00_001d_u32.to_be_bytes());
    let mut short_header = V1_CLIENT.to_vec();
    short_header[0] &= !LONG_HEADER;
    let mut handshake_packet = V1_CLIENT.to_vec();
    handshake_packet[0] = handshake_packet[0] & 0xcf | 0b10 << 4;
    for datagram in [
        &b"a datagram of another protocol"[..],
        &[],
        &other_version[..],
        &short_header[..],
        &handshake_packet[..],
    ] {
        let run = offer_all(&mut QuicReader::new(), &[datagram], Some("example.com"));
        assert!(run.asked.is_empty());
        assert!(matches!(run.outcomes[..], [Offered::Carry]), "{run:?}");
    }
}

#[test]
fn an_initial_behind_a_datagram_carried_unread_is_read() {
    // A server passes over what it cannot read and takes an Initial from a
    // later datagram, so the flow is read past its first.
    let run = offer_all(
        &mut QuicReader::new(),
        &[b"nothing a server reads", V1_CLIENT],
        Some("example.com"),
    );
    assert!(matches!(run.outcomes[0], Offered::Carry), "{run:?}");
    assert!(
        matches!(run.outcomes[1], Offered::Refused { .. }),
        "{run:?}"
    );
}

#[test]
fn a_later_initial_of_a_connection_is_held_to_the_clienthello_read() {
    let hello = hex(CLIENT_FRAMES);
    // The CRYPTO frame's data, past its type, offset and length.
    let data = &hello[4..];
    let mut reader = QuicReader::new();
    assert!(matches!(
        offer_all(&mut reader, &[V1_CLIENT], None).outcomes[..],
        [Offered::Carry]
    ));
    // Behind the server's first answer the client names a connection ID the
    // server chose, under the keys of the first.
    let chosen = [0x5a; 8];
    let again = initial(
        Version::V1,
        &chosen,
        &CONNECTION_ID,
        3,
        &crypto(0, &data[..40]),
    );
    let run = offer_all(&mut reader, &[&again], Some("example.com"));
    assert!(run.asked.is_empty(), "decided once");
    assert!(matches!(run.outcomes[..], [Offered::Carry]), "{run:?}");
    // What lies past the ClientHello read is not read.
    let past = initial(
        Version::V1,
        &chosen,
        &CONNECTION_ID,
        4,
        &crypto(data.len(), b"a second ClientHello"),
    );
    assert!(matches!(
        offer_all(&mut reader, &[&past], None).outcomes[..],
        [Offered::Carry]
    ));
    // A byte of it that differs from the one read is refused.
    let mut changed = data[..40].to_vec();
    changed[20] ^= 1;
    let changed = initial(
        Version::V1,
        &chosen,
        &CONNECTION_ID,
        5,
        &crypto(0, &changed),
    );
    let run = offer_all(&mut reader, &[&changed], None);
    assert!(
        matches!(
            &run.outcomes[..],
            [Offered::Refused { refusal: FlowRefusal::ServerNameUnreadable { reason }, answer: Some(_) }]
                if reason.contains("disagree")
        ),
        "{run:?}"
    );
}

#[test]
fn two_frames_that_disagree_on_a_byte_are_refused() {
    let datagrams = datagrams(handshake(LONG_HELLO), 1100, 0);
    let mut reader = QuicReader::new();
    assert!(matches!(
        offer_all(&mut reader, &[&datagrams[0]], None).outcomes[..],
        [Offered::Held]
    ));
    let mut changed = handshake(LONG_HELLO)[..100].to_vec();
    changed[50] ^= 1;
    let changed = initial(
        Version::V1,
        &CONNECTION_ID,
        &CONNECTION_ID,
        7,
        &crypto(0, &changed),
    );
    let run = offer_all(&mut reader, &[&changed], None);
    assert!(
        matches!(
            &run.outcomes[..],
            [Offered::Refused { refusal: FlowRefusal::ServerNameUnreadable { reason }, .. }]
                if reason.contains("disagree")
        ),
        "{run:?}"
    );
}

#[test]
fn an_initial_that_does_not_read_is_refused() {
    let mut tampered = V1_CLIENT.to_vec();
    tampered[600] ^= 1;
    let mut cut = V1_CLIENT.to_vec();
    cut.truncate(1100);
    let stream = initial(
        Version::V1,
        &CONNECTION_ID,
        &CONNECTION_ID,
        0,
        &[0x08, 0x00, 0x00],
    );
    let empty_frames = initial(Version::V1, &CONNECTION_ID, &CONNECTION_ID, 0, &[]);
    let crypto_long = initial(
        Version::V1,
        &CONNECTION_ID,
        &CONNECTION_ID,
        0,
        &crypto(MAX_HEAD - 2, b"past the bound"),
    );
    for (datagram, cause) in [
        (&tampered[..], "opens"),
        (&cut[..], "longer than its datagram"),
        (&stream[..], "no Initial carries"),
        (&crypto_long[..], "16 KiB"),
    ] {
        let run = offer_all(&mut QuicReader::new(), &[datagram], None);
        assert!(
            matches!(
                &run.outcomes[..],
                [Offered::Refused { refusal: FlowRefusal::ServerNameUnreadable { reason }, .. }]
                    if reason.contains(cause)
            ),
            "{cause}: {run:?}"
        );
    }
    // An Initial whose padding is all its payload is no ClientHello yet.
    let run = offer_all(&mut QuicReader::new(), &[&empty_frames], None);
    assert!(matches!(run.outcomes[..], [Offered::Held]), "{run:?}");
}

#[test]
fn a_clienthello_past_the_datagrams_held_is_refused() {
    let begun = initial(
        Version::V1,
        &CONNECTION_ID,
        &CONNECTION_ID,
        0,
        &crypto(0, &handshake(LONG_HELLO)[..100]),
    );
    let ping = initial(Version::V1, &CONNECTION_ID, &CONNECTION_ID, 1, &[PING]);
    let mut datagrams = vec![&begun[..]];
    datagrams.extend(std::iter::repeat_n(&ping[..], HELD_DATAGRAMS));
    let run = offer_all(&mut QuicReader::new(), &datagrams, None);
    assert!(
        run.outcomes[..HELD_DATAGRAMS]
            .iter()
            .all(|outcome| matches!(outcome, Offered::Held)),
        "{run:?}"
    );
    assert!(
        matches!(
            &run.outcomes[HELD_DATAGRAMS],
            Offered::Refused { refusal: FlowRefusal::ServerNameUnreadable { reason }, answer: Some(_) }
                if reason.contains("32 datagrams")
        ),
        "{run:?}"
    );
}

#[test]
fn a_clienthello_unfinished_past_the_deadline_is_refused() {
    let datagrams = datagrams(handshake(LONG_HELLO), 1100, 0);
    let mut reader = QuicReader::new();
    let start = Instant::now();
    assert!(matches!(
        reader.offer(&datagrams[0], |_| Ok(()), start),
        Offered::Held
    ));
    assert_eq!(reader.deadline(), Some(start + FIRST_BYTES_DEADLINE));
    let short = start + FIRST_BYTES_DEADLINE - Duration::from_millis(1);
    assert_eq!(reader.expire(short), None);
    assert_eq!(
        reader.expire(start + FIRST_BYTES_DEADLINE),
        Some(FlowRefusal::ServerNameUnfinished)
    );
    assert_eq!(reader.deadline(), None, "nothing is held");
    // The rest of it arrives for a connection refused already.
    let run = offer_all(&mut reader, &[&datagrams[1]], None);
    assert!(run.asked.is_empty());
    assert!(
        matches!(run.outcomes[..], [Offered::Dropped { answer: Some(_) }]),
        "{run:?}"
    );
}

#[test]
fn a_connection_past_those_read_at_once_is_refused() {
    let mut reader = QuicReader::new();
    let begun = |id: u8| {
        initial(
            Version::V1,
            &[id; 8],
            &[id; 8],
            0,
            &crypto(0, &handshake(LONG_HELLO)[..100]),
        )
    };
    for id in 0..u8::try_from(MAX_CONNECTIONS).unwrap() {
        assert!(matches!(
            offer_all(&mut reader, &[&begun(id)], None).outcomes[..],
            [Offered::Held]
        ));
    }
    let run = offer_all(&mut reader, &[&begun(9)], None);
    assert!(
        matches!(
            &run.outcomes[..],
            [Offered::Refused { refusal: FlowRefusal::ServerNameUnreadable { reason }, .. }]
                if reason.contains("beside four")
        ),
        "{run:?}"
    );
    // A decided connection gives its place to a new one.
    let mut reader = QuicReader::new();
    let whole = |id: u8| initial(Version::V1, &[id; 8], &[id; 8], 0, &hex(CLIENT_FRAMES));
    for id in 0..5 {
        let run = offer_all(&mut reader, &[&whole(id)], None);
        assert!(matches!(run.outcomes[..], [Offered::Carry]), "{run:?}");
    }
    assert_eq!(reader.connections.len(), MAX_CONNECTIONS);
}

#[test]
fn an_admitted_server_waits_for_an_initial_that_is_forwarded() {
    let whole = |id: u8| initial(Version::V1, &[id; 8], &[id; 8], 0, &hex(CLIENT_FRAMES));
    // The second of two connections in one datagram is refused, and the first
    // dropped with it.
    let mut reader = QuicReader::new();
    let mut decided = 0;
    let both = [whole(1), whole(2)].concat();
    let second = |_: &[Host]| {
        decided += 1;
        match decided {
            1 => Ok(()),
            _ => Err(unreadable("the second")),
        }
    };
    let offered = reader.offer(&both, second, Instant::now());
    assert!(matches!(offered, Offered::Refused { .. }), "{offered:?}");
    let run = offer_all(&mut reader, &[&whole(1)], None);
    assert!(matches!(run.outcomes[..], [Offered::Carry]), "{run:?}");
    assert!(run.asked.is_empty(), "it is not decided again");
    assert_eq!(reader.take_admitted(), example());
    assert_eq!(reader.take_admitted(), []);

    // More connections in one datagram than the flow reads at once leave
    // nothing out.
    let many: Vec<Vec<u8>> = (3..9).map(whole).collect();
    let run = offer_all(&mut reader, &[&many.concat()], None);
    assert!(matches!(run.outcomes[..], [Offered::Carry]), "{run:?}");
    assert_eq!(reader.take_admitted().len(), many.len());
}

#[test]
fn a_connection_refused_and_forgotten_is_read_anew() {
    let datagrams = datagrams(handshake(LONG_HELLO), 1100, 0);
    let mut reader = QuicReader::new();
    let start = Instant::now();
    let _ = reader.offer(&datagrams[0], |_| Ok(()), start);
    assert!(reader.expire(start + FIRST_BYTES_DEADLINE).is_some());
    reader.forget_refused();
    let run = offer_all(&mut reader, &[&datagrams[0], &datagrams[1]], None);
    assert_eq!(run.asked, [example()]);
}

#[test]
fn the_fuzz_oracle_holds_for_a_few_cuts() {
    let body = &handshake(LONG_HELLO)[4..];
    for (size, order) in [(1, 0), (13, 1), (255, 2), (100, 5)] {
        let mut input = vec![size, order];
        input.extend_from_slice(body);
        exercise(&input);
    }
    exercise(&[3, 0]);
    exercise(&[200, 3, 1, 2, 3]);
}
