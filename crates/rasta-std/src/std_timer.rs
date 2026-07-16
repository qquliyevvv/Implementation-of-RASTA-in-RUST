use rasta_platform::Timer;

/// Non-blocking standard-library timer used by the desktop event loop.
pub struct StdTimer {
    start_time: Option<std::time::Instant>,
    duration: std::time::Duration,
}

impl Default for StdTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl StdTimer {
    /// Creates a stopped timer.
    pub fn new() -> Self {
        Self {
            start_time: None,
            duration: std::time::Duration::from_millis(0),
        }
    }
}

impl Timer for StdTimer {
    fn start(&mut self, duration_ms: u32) {
        self.start_time = Some(std::time::Instant::now());
        self.duration = std::time::Duration::from_millis(u64::from(duration_ms));
    }

    fn expired(&self) -> bool {
        if let Some(start) = self.start_time {
            start.elapsed() >= self.duration
        } else {
            false
        }
    }

    fn stop(&mut self) {
        self.start_time = None;
    }
}

#[cfg(test)]
mod tests {
    use super::StdTimer;
    use rasta_platform::Timer;
    use std::thread::sleep;
    use std::time::Duration;

    /// Real wait comfortably longer than the short timer durations under test.
    const WAIT_MS: u64 = 15;
    /// Short armed duration that reliably elapses within `WAIT_MS`.
    const SHORT_MS: u32 = 5;
    /// Long armed duration that never elapses during a fast test.
    const LONG_MS: u32 = 10_000;

    #[test]
    fn fresh_timer_is_not_expired() {
        let timer = StdTimer::new();
        assert!(!timer.expired());
    }

    #[test]
    fn default_timer_is_not_expired() {
        let timer = StdTimer::default();
        assert!(!timer.expired());
    }

    #[test]
    fn not_expired_before_duration_elapses() {
        let mut timer = StdTimer::new();
        timer.start(LONG_MS);
        assert!(!timer.expired());
    }

    #[test]
    fn expired_after_duration_passes() {
        let mut timer = StdTimer::new();
        timer.start(SHORT_MS);
        sleep(Duration::from_millis(WAIT_MS));
        assert!(timer.expired());
    }

    #[test]
    fn stop_disarms_an_expired_timer() {
        let mut timer = StdTimer::new();
        timer.start(SHORT_MS);
        sleep(Duration::from_millis(WAIT_MS));
        assert!(timer.expired());
        timer.stop();
        assert!(!timer.expired());
    }

    #[test]
    fn restart_rewinds_an_expired_deadline() {
        let mut timer = StdTimer::new();
        timer.start(SHORT_MS);
        sleep(Duration::from_millis(WAIT_MS));
        assert!(timer.expired());
        // Re-arming must clear the already-elapsed deadline.
        timer.start(LONG_MS);
        assert!(!timer.expired());
    }

    #[test]
    fn zero_duration_is_immediately_expired() {
        let mut timer = StdTimer::new();
        timer.start(0);
        // elapsed() >= Duration::ZERO holds instantly.
        assert!(timer.expired());
    }
}
