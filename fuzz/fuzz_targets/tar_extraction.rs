//! A tar archive, compressed or not, extracted into a directory of its own, over
//! arbitrary input: no panic, and nothing written beside that directory.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| ferroday_cage::fuzzing::tar_extraction(bytes));
