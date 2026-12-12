//! Poison-aware lock helpers shared by every TarFS crate.
//!
//! A `std::sync::Mutex` is poisoned when a thread panics while holding it. Calling
//! `.lock().unwrap()` afterwards turns one panic into a cascade that takes down the daemon
//! or mount. These helpers make the policy explicit at each call site:
//!
//! * [`MutexExt::lock_or_recover`] / [`RwLockExt::read_or_recover`] / [`RwLockExt::write_or_recover`]
//!   are for plain state (configuration, flags, maps, caches) that stays usable after a panic.
//!   The first poisoning is logged, the poison flag is cleared, and the inner guard is returned.
//! * [`MutexExt::lock_checked`] / [`RwLockExt::read_checked`] / [`RwLockExt::write_checked`]
//!   are for state that guards a multi-step invariant. Poison is reported as a
//!   [`PoisonedLock`] error that callers propagate (HTTP 500, `EIO`, ...) and the flag stays
//!   set, so the owner stays marked unhealthy instead of serving half-updated state.

// This module is the one sanctioned place that calls the raw std lock methods.
#![allow(clippy::disallowed_methods)]

use std::panic::Location;
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Error returned by the `*_checked` helpers when a lock was poisoned by a panicking thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoisonedLock {
    /// Source location of the lock call that observed the poison.
    pub location: &'static Location<'static>,
}

impl std::fmt::Display for PoisonedLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "lock poisoned at {}:{}: a thread panicked while holding it, state may be inconsistent",
            self.location.file(),
            self.location.line()
        )
    }
}

impl std::error::Error for PoisonedLock {}

#[cold]
fn report_recovered(kind: &str, location: &'static Location<'static>) {
    tracing::error!(
        lock = kind,
        file = location.file(),
        line = location.line(),
        "recovered poisoned lock: a thread panicked while holding it"
    );
}

#[cold]
fn report_poisoned(kind: &str, location: &'static Location<'static>) -> PoisonedLock {
    tracing::error!(
        lock = kind,
        file = location.file(),
        line = location.line(),
        "poisoned lock rejected: a thread panicked while holding it, refusing to use possibly inconsistent state"
    );
    PoisonedLock { location }
}

/// Poison-aware access to [`Mutex`].
pub trait MutexExt<T: ?Sized> {
    /// Lock, recovering the inner data if the mutex is poisoned. Use for plain state only.
    fn lock_or_recover(&self) -> MutexGuard<'_, T>;
    /// Lock, returning [`PoisonedLock`] if the mutex is poisoned. Use for invariant-bearing state.
    fn lock_checked(&self) -> Result<MutexGuard<'_, T>, PoisonedLock>;
}

impl<T: ?Sized> MutexExt<T> for Mutex<T> {
    #[track_caller]
    fn lock_or_recover(&self) -> MutexGuard<'_, T> {
        match self.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                report_recovered("mutex", Location::caller());
                self.clear_poison();
                poisoned.into_inner()
            }
        }
    }

    #[track_caller]
    fn lock_checked(&self) -> Result<MutexGuard<'_, T>, PoisonedLock> {
        self.lock().map_err(|_| report_poisoned("mutex", Location::caller()))
    }
}

/// Poison-aware access to [`RwLock`].
pub trait RwLockExt<T: ?Sized> {
    fn read_or_recover(&self) -> RwLockReadGuard<'_, T>;
    fn write_or_recover(&self) -> RwLockWriteGuard<'_, T>;
    fn read_checked(&self) -> Result<RwLockReadGuard<'_, T>, PoisonedLock>;
    fn write_checked(&self) -> Result<RwLockWriteGuard<'_, T>, PoisonedLock>;
}

impl<T: ?Sized> RwLockExt<T> for RwLock<T> {
    #[track_caller]
    fn read_or_recover(&self) -> RwLockReadGuard<'_, T> {
        match self.read() {
            Ok(guard) => guard,
            Err(poisoned) => {
                report_recovered("rwlock", Location::caller());
                self.clear_poison();
                poisoned.into_inner()
            }
        }
    }

    #[track_caller]
    fn write_or_recover(&self) -> RwLockWriteGuard<'_, T> {
        match self.write() {
            Ok(guard) => guard,
            Err(poisoned) => {
                report_recovered("rwlock", Location::caller());
                self.clear_poison();
                poisoned.into_inner()
            }
        }
    }

    #[track_caller]
    fn read_checked(&self) -> Result<RwLockReadGuard<'_, T>, PoisonedLock> {
        self.read().map_err(|_| report_poisoned("rwlock", Location::caller()))
    }

    #[track_caller]
    fn write_checked(&self) -> Result<RwLockWriteGuard<'_, T>, PoisonedLock> {
        self.write().map_err(|_| report_poisoned("rwlock", Location::caller()))
    }
}
