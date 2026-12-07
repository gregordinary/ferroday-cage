//! A destination rule's text, as the network stack's builder and a profile
//! read one, over arbitrary input: no panic, a refusal names the text, the
//! text reads the same whatever its ASCII case, and a rule that parses is
//! written back in text that parses to an equal rule and is written back the
//! same.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| ferroday_cage::fuzzing::destination_rule(text));
