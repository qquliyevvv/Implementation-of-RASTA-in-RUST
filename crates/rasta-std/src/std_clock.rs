use rasta_platform::Clock;
use std::sync::OnceLock;

/// Process-wide monotonic millisecond clock adapter.
///
/// Values intentionally wrap at `u32::MAX`; protocol arithmetic handles that
/// wrap without consulting wall-clock time.
pub struct StdClock;

fn monotonic_base() -> &'static std::time::Instant {
    static BASE: OnceLock<std::time::Instant> = OnceLock::new();
    BASE.get_or_init(std::time::Instant::now)
}

impl Clock for StdClock {
    fn now_ms(&self) -> u32 {
        std::time::Instant::now()
            .duration_since(*monotonic_base())
            .as_millis() as u32
    }
}

#[cfg(test)]
mod tests {
    use super::StdClock;
    use rasta_platform::Clock;
    use std::thread::sleep;
    use std::time::Duration;

    #[test]
    fn now_ms_is_monotonic_non_decreasing() {
        let clock = StdClock;
        let mut previous = clock.now_ms();
        for _ in 0..1000 {
            let current = clock.now_ms();
            assert!(
                current >= previous,
                "monotonic clock went backwards: {previous} -> {current}"
            );
            previous = current;
        }
    }

    #[test]
    fn now_ms_advances_after_a_real_sleep() {
        let clock = StdClock;
        let before = clock.now_ms();
        sleep(Duration::from_millis(15));
        let after = clock.now_ms();
        // sleep guarantees at least 15ms; the integral offset survives the
        // millisecond truncation in `now_ms`.
        assert!(
            after >= before + 15,
            "clock did not advance across a 15ms sleep: {before} -> {after}"
        );
    }

    #[test]
    fn independently_constructed_clocks_share_one_base() {
        let early_clock = StdClock;
        let early = early_clock.now_ms();
        sleep(Duration::from_millis(15));
        // A clock created 15ms later reads a strictly larger elapsed value only
        // because it resolves against the same process-wide monotonic base. A
        // per-instance base would report roughly zero here.
        let late_clock = StdClock;
        let late = late_clock.now_ms();
        assert!(
            late >= early + 15,
            "second clock does not share the first clock's base: early={early}, late={late}"
        );
    }
}
