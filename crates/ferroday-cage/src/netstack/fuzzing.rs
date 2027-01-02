//! The stack's readers of guest input, for the fuzz targets alone, and for
//! the crate's test that runs every target over the committed fixtures.

/// Reads `message` as the stack's nameserver reads a guest's DNS message,
/// and writes every reply it can write to it.
pub fn dns_query(message: &[u8]) {
    super::dns::exercise(message);
}

/// Reads a ClientHello's body as the stack reads a TCP flow's first bytes,
/// in one record and in records of the size `input`'s first byte gives.
pub fn client_hello(input: &[u8]) {
    super::server_name::exercise_client_hello(input);
}

/// Reads a ClientHello whose body is `input` past its first two bytes as the
/// stack reads a QUIC connection's on a UDP flow: in CRYPTO frames of the size
/// the first byte gives, in Initial packets in the order the second gives.
pub fn quic_initial(input: &[u8]) {
    super::quic::exercise(input);
}

/// Reads `bytes` as the stack reads a TCP flow's first bytes, as a request
/// head where they begin one.
pub fn http_head(bytes: &[u8]) {
    super::server_name::exercise_http_head(bytes);
}

/// Reads `input` as the stack reads both sides of a held TCP flow, the
/// guest's requests and the host's answers to those that ask to leave HTTP.
pub fn held_stream(input: &[u8]) {
    super::held_stream::exercise(input);
}

/// Classifies `frame` as the stack's pump classifies a frame the guest writes
/// to its link, before the interface reads it.
pub fn guest_frame(frame: &[u8]) {
    super::sniff::exercise(frame);
}

/// Reads `input` as the stack's nameserver reads the queries one guest TCP
/// connection sends, as they arrive in segments of the size `input`'s first
/// byte gives.
pub fn dns_stream(input: &[u8]) {
    super::nameserver::exercise(input);
}

/// Reads `text` as a destination rule, as the stack's builder and a profile
/// read one, and writes the rule back.
pub fn destination_rule(text: &[u8]) {
    super::policy::exercise(text);
}

/// Reads `text` as a destination to explain, and writes the query back. One
/// reader of the explanation's queries, which `explain_query` runs.
pub(crate) fn destination_query(text: &[u8]) {
    super::policy::exercise_query(text);
}
