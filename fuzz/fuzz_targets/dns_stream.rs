//! The queries one guest TCP connection sends the network stack's nameserver,
//! as it takes them from the connection's receive queue, over arbitrary input
//! arriving in segments of the size its first byte gives: no panic, the same
//! queries and the same ending whatever the segments, each query one the
//! nameserver takes after the length that states it, and no connection left
//! waiting on a query its queue cannot hold.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| ferroday_cage::fuzzing::dns_stream(input));
