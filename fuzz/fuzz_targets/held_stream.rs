//! Both sides of a TCP flow the network stack holds to its name rules, as it
//! reads the guest's requests and the host's answers to those that ask to leave
//! HTTP, over arbitrary input: no panic, a decision that does not depend on the
//! segments either side's bytes arrive in, and no server in what is forwarded
//! that the rules did not admit.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| ferroday_cage::fuzzing::held_stream(input));
