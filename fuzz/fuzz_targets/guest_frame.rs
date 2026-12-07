//! A frame the guest writes to its link, as the network stack's pump
//! classifies it before the interface reads it, over arbitrary input: no
//! panic, a frame cut short classifies as nothing or as the whole does, and
//! what a frame classifies as agrees with its bytes, read at the offsets their
//! protocols fix.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|frame: &[u8]| ferroday_cage::fuzzing::guest_frame(frame));
