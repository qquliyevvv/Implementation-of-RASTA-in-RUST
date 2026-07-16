//! Abstract timer scheduling.

/// Platform timer controlled by protocol code through a duration only.
pub trait Timer {
    /// Arms or rewinds the timer for `duration_ms` milliseconds.
    fn start(&mut self, duration_ms: u32);

    /// Reports whether the currently armed deadline has elapsed.
    fn expired(&self) -> bool;

    /// Disarms the timer.
    fn stop(&mut self);
}
