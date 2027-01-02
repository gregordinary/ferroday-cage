//! A query's text, as an explanation of a system call or of a destination
//! reads one, over arbitrary input: no panic, a refusal names the text, and a
//! query that parses is written back in text that parses to an equal query and
//! is written back the same.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| ferroday_cage::fuzzing::explain_query(text));
