//! The wall clock, as the provisioners read it.

/// The current time as a Unix timestamp, or `None` if the clock is before
/// the epoch (which would make a freshness check meaningless).
///
/// Here rather than in any one layer because reading the wall clock is nobody's
/// question: a signature's validity window, a release's deadline, and the
/// timestamp a published pool stamps all need it, and a second reading of the
/// clock is a second answer to when it is.
pub(crate) fn now_epoch() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs() as i64)
}

/// How many seconds ahead of the system clock a signed document may date itself:
/// apt's `Acquire::Max-FutureTime`, whose default is 10 seconds. It allows for
/// two clocks that disagree a little, and no more: a document dated ahead of the
/// clock is as old as whoever dated it cares to have it, so a bound on its age
/// says nothing of it.
pub(in crate::provision) const MAX_FUTURE_SECONDS: i64 = 10;

/// Whether a signed document `dated` at one Unix timestamp is further ahead of
/// `now`, another, than [`MAX_FUTURE_SECONDS`] allows.
pub(in crate::provision) fn not_valid_yet(dated: i64, now: i64) -> bool {
    dated.saturating_sub(now) > MAX_FUTURE_SECONDS
}
