//! The responses of an HTTP mirror, down one connection, over arbitrary input:
//! no panic, no body past its cap, and no redirect that resolves to a path the
//! next request would not name as written.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| ferroday_cage::fuzzing::http_response(bytes));
