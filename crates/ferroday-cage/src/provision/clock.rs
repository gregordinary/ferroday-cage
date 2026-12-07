//! The wall clock, as the provisioners read it.

/// The current time as a Unix timestamp, or `None` if the clock is before
/// the epoch (which would make a freshness check meaningless).
///
/// Here rather than in any one layer because reading the wall clock is nobody's
/// question: a signature's validity window, a release's deadline, and the
/// timestamp a published pool stamps are three layers' worth of caller, and a
/// second reading of the clock is a second answer to when it is.
pub(crate) fn now_epoch() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs() as i64)
}
