//! A QUIC connection's ClientHello, as the network stack reads it from the
//! Initial packets on a UDP flow, whose body is arbitrary input: no panic, and
//! the reading a TCP flow's reader gives the same ClientHello, however its
//! CRYPTO frames are cut and its packets ordered.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| ferroday_cage::fuzzing::quic_initial(input));
