//! Monotonic clock input.

/// Supplies a wrapping millisecond count from a monotonic time base.
pub trait Clock {
    /// Returns the current local monotonic time in milliseconds.
    fn now_ms(&self) -> u32;
}
