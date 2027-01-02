//! Taking a lock whatever a panic left.

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Takes `mutex`, blocking, also where a thread panicked while it held it.
///
/// Such a panic says nothing about what this library keeps behind a lock: each
/// one guards a value that is replaced or moved on whole, so it is whole
/// whatever the thread that held it did. A value a panic could leave half
/// changed is not one to take this way.
pub(crate) fn take<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Waits on `condition` with `held`, a lock [`take`] took, and takes the lock
/// again as `take` does, whatever a panic left.
///
/// A wait returns without a notification too, so a caller waits in a loop
/// that asks again for what it waits for.
#[cfg(feature = "tarball")]
pub(crate) fn wait<'a, T>(
    condition: &std::sync::Condvar,
    held: MutexGuard<'a, T>,
) -> MutexGuard<'a, T> {
    condition.wait(held).unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_a_panic_left_is_taken() {
        let mutex = Mutex::new(1);
        std::thread::scope(|scope| {
            let holder = scope.spawn(|| {
                let _held = take(&mutex);
                panic!("while the lock is held");
            });
            assert!(holder.join().is_err());
        });
        assert!(mutex.is_poisoned());
        *take(&mutex) += 1;
        assert_eq!(*take(&mutex), 2);
    }
}
