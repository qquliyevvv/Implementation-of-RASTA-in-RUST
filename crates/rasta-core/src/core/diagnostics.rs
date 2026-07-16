//! Allocation-free SR channel-quality diagnostics from DIN 5.5.6.4.
//!
//! The DIN deliberately leaves the number and shape of the `0..=Tmax`
//! sub-intervals to configuration. This module therefore stores a bounded,
//! fixed-capacity set of project-provided upper boundaries rather than
//! selecting an undocumented distribution.

use super::ProtocolErrorCounters;
use crate::core::config::MAX_DIAGNOSTIC_WINDOW;

/// Mandatory fixed implementation capacity for `NdiagWindow`.
pub const MAX_SR_DIAGNOSTIC_WINDOW: u32 = 40;
const _: [(); MAX_SR_DIAGNOSTIC_WINDOW as usize] = [(); MAX_DIAGNOSTIC_WINDOW as usize];

/// Maximum number of configured `Trtd`/`Talive` sub-intervals.
pub const MAX_TIMING_BUCKETS: usize = 8;

/// Fixed report queue capacity. A complete window and its immediately
/// following early-close report can coexist until the application drains them.
pub const SR_DIAGNOSTIC_REPORT_CAPACITY: usize = 2;

/// Errors detected while constructing a fixed SR diagnostic distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrDiagnosticConfigError {
    /// `NdiagWindow` must be in `1..=40`.
    InvalidWindowSize,
    /// `Tmax` must be greater than zero.
    InvalidMaximumAge,
    /// At least one and at most [`MAX_TIMING_BUCKETS`] intervals are required.
    InvalidBucketCount,
    /// Upper boundaries must increase strictly.
    NonIncreasingBoundary,
    /// The final inclusive upper boundary must equal `Tmax`.
    FinalBoundaryDoesNotMatchMaximumAge,
}

/// Errors detected while observing one timeout-related PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrDiagnosticObservationError {
    /// Samples are accepted only while an established connection window is
    /// active.
    ConnectionNotActive,
    /// A timely established-connection sample must be in `0..=Tmax`.
    SampleOutsideMaximumAge,
    /// A validated fixed-array invariant could not be satisfied.
    InvalidBucketInvariant,
}

/// Origin of one emitted distribution report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrTimingWindowEnd {
    /// Exactly `NdiagWindow` timeout-related messages were observed.
    Complete,
    /// The connection closed before the current measurement window completed.
    EarlyConnectionClose,
}

/// `Trtd` and `Talive` calculated for one accepted timeout-related PDU.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeoutTimingSample {
    /// `Tlocal + clock granularity - CTSPDU`, in milliseconds.
    pub trtd_ms: u32,
    /// `Tlocal - CTSR`, in milliseconds.
    pub talive_ms: u32,
}

impl TimeoutTimingSample {
    /// Calculates both DIN values using wrapping timestamp arithmetic.
    ///
    /// `previous_ctsr` is the reference stored before accepting a newer
    /// confirmed timestamp from the current PDU.
    pub const fn from_timestamps(
        local_time_ms: u32,
        clock_granularity_ms: u32,
        confirmed_timestamp_ms: u32,
        previous_ctsr_ms: u32,
    ) -> Self {
        Self {
            trtd_ms: local_time_ms
                .wrapping_add(clock_granularity_ms)
                .wrapping_sub(confirmed_timestamp_ms),
            talive_ms: local_time_ms.wrapping_sub(previous_ctsr_ms),
        }
    }
}

/// Fixed-capacity, project-configured inclusive upper bucket boundaries.
///
/// A sample belongs to the first bucket whose upper boundary is greater than
/// or equal to the sample. Consequently a configuration `[10, 20, 100]`
/// represents `0..=10`, `11..=20`, and `21..=100` milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimingBucketBoundaries {
    upper_bounds_ms: [u32; MAX_TIMING_BUCKETS],
    bucket_count: usize,
    t_max_ms: u32,
}

impl TimingBucketBoundaries {
    /// Copies and validates project-provided boundaries without allocation.
    pub fn try_new(
        t_max_ms: u32,
        upper_bounds_ms: &[u32],
    ) -> Result<Self, SrDiagnosticConfigError> {
        if t_max_ms == 0 {
            return Err(SrDiagnosticConfigError::InvalidMaximumAge);
        }
        if upper_bounds_ms.is_empty() || upper_bounds_ms.len() > MAX_TIMING_BUCKETS {
            return Err(SrDiagnosticConfigError::InvalidBucketCount);
        }

        let mut stored = [0u32; MAX_TIMING_BUCKETS];
        let mut previous = None;
        for (index, boundary) in upper_bounds_ms.iter().copied().enumerate() {
            if previous.is_some_and(|value| boundary <= value) {
                return Err(SrDiagnosticConfigError::NonIncreasingBoundary);
            }
            let Some(destination) = stored.get_mut(index) else {
                return Err(SrDiagnosticConfigError::InvalidBucketCount);
            };
            *destination = boundary;
            previous = Some(boundary);
        }
        if previous != Some(t_max_ms) {
            return Err(SrDiagnosticConfigError::FinalBoundaryDoesNotMatchMaximumAge);
        }

        Ok(Self {
            upper_bounds_ms: stored,
            bucket_count: upper_bounds_ms.len(),
            t_max_ms,
        })
    }

    /// Number of configured intervals represented in the fixed arrays.
    pub const fn bucket_count(self) -> usize {
        self.bucket_count
    }

    /// Configured `Tmax` and final inclusive boundary, in milliseconds.
    pub const fn t_max_ms(self) -> u32 {
        self.t_max_ms
    }

    /// Returns all fixed slots. Only indices below [`Self::bucket_count`] are
    /// configured.
    pub const fn upper_bounds_array(self) -> [u32; MAX_TIMING_BUCKETS] {
        self.upper_bounds_ms
    }

    fn bucket_for(self, sample_ms: u32) -> Option<usize> {
        self.upper_bounds_ms
            .iter()
            .take(self.bucket_count)
            .position(|boundary| sample_ms <= *boundary)
    }
}

/// Immutable notification payload for one completed or partial window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrTimingDiagnosticReport {
    /// Why the report was emitted.
    pub window_end: SrTimingWindowEnd,
    /// Configured timeout-related message count for a full window.
    pub n_diag_window: u32,
    /// Number of timeout-related messages represented by this report.
    pub observed_samples: u32,
    /// Boundaries required to interpret both counter arrays.
    pub boundaries: TimingBucketBoundaries,
    /// `Trtd` counts; unused fixed slots remain zero.
    pub trtd_counters: [u32; MAX_TIMING_BUCKETS],
    /// `Talive` counts; unused fixed slots remain zero.
    pub talive_counters: [u32; MAX_TIMING_BUCKETS],
    /// DIN 5.5.5 error counters captured at the same notification boundary.
    pub error_counters: ProtocolErrorCounters,
}

/// Fixed-memory SR timing diagnostic accumulator and report queue.
pub struct SrTimingDiagnostics {
    boundaries: TimingBucketBoundaries,
    n_diag_window: u32,
    observed_samples: u32,
    trtd_counters: [u32; MAX_TIMING_BUCKETS],
    talive_counters: [u32; MAX_TIMING_BUCKETS],
    reports: [Option<SrTimingDiagnosticReport>; SR_DIAGNOSTIC_REPORT_CAPACITY],
    report_read_index: usize,
    report_write_index: usize,
    report_count: usize,
    report_overflows: u32,
    connection_active: bool,
}

impl SrTimingDiagnostics {
    /// Constructs an inactive accumulator. Call [`Self::start_connection`]
    /// when the SR state enters `Up`.
    pub fn try_new(
        n_diag_window: u32,
        boundaries: TimingBucketBoundaries,
    ) -> Result<Self, SrDiagnosticConfigError> {
        if n_diag_window == 0 || n_diag_window > MAX_SR_DIAGNOSTIC_WINDOW {
            return Err(SrDiagnosticConfigError::InvalidWindowSize);
        }
        Ok(Self {
            boundaries,
            n_diag_window,
            observed_samples: 0,
            trtd_counters: [0; MAX_TIMING_BUCKETS],
            talive_counters: [0; MAX_TIMING_BUCKETS],
            reports: [None; SR_DIAGNOSTIC_REPORT_CAPACITY],
            report_read_index: 0,
            report_write_index: 0,
            report_count: 0,
            report_overflows: 0,
            connection_active: false,
        })
    }

    /// Starts a fresh measurement window on connection establishment.
    /// Repeated calls while already active are deliberately idempotent.
    pub fn start_connection(&mut self) {
        if !self.connection_active {
            self.clear_current_window();
            self.connection_active = true;
        }
    }

    /// Records one timeout-related message in both configured distributions.
    /// A full-window report is queued and the active counters reset exactly
    /// when `NdiagWindow` is reached.
    pub fn observe_timeout_related(
        &mut self,
        sample: TimeoutTimingSample,
        error_counters: ProtocolErrorCounters,
    ) -> Result<(), SrDiagnosticObservationError> {
        if !self.connection_active {
            return Err(SrDiagnosticObservationError::ConnectionNotActive);
        }
        if sample.trtd_ms > self.boundaries.t_max_ms()
            || sample.talive_ms > self.boundaries.t_max_ms()
        {
            return Err(SrDiagnosticObservationError::SampleOutsideMaximumAge);
        }

        let Some(trtd_bucket) = self.boundaries.bucket_for(sample.trtd_ms) else {
            return Err(SrDiagnosticObservationError::InvalidBucketInvariant);
        };
        let Some(talive_bucket) = self.boundaries.bucket_for(sample.talive_ms) else {
            return Err(SrDiagnosticObservationError::InvalidBucketInvariant);
        };
        let Some(trtd_counter) = self.trtd_counters.get_mut(trtd_bucket) else {
            return Err(SrDiagnosticObservationError::InvalidBucketInvariant);
        };
        *trtd_counter = trtd_counter.saturating_add(1);
        let Some(talive_counter) = self.talive_counters.get_mut(talive_bucket) else {
            return Err(SrDiagnosticObservationError::InvalidBucketInvariant);
        };
        *talive_counter = talive_counter.saturating_add(1);
        self.observed_samples = self.observed_samples.saturating_add(1);

        if self.observed_samples >= self.n_diag_window {
            self.enqueue_current_report(SrTimingWindowEnd::Complete, error_counters);
            self.clear_current_window();
        }
        Ok(())
    }

    /// Queues the current, possibly empty, partial distribution before the
    /// connection is cleaned up. A repeated close is a no-op.
    pub fn close_connection(&mut self, error_counters: ProtocolErrorCounters) {
        if !self.connection_active {
            return;
        }
        self.enqueue_current_report(SrTimingWindowEnd::EarlyConnectionClose, error_counters);
        self.clear_current_window();
        self.connection_active = false;
    }

    /// Retrieves the oldest completed or early-close notification payload.
    pub fn take_report(&mut self) -> Option<SrTimingDiagnosticReport> {
        if self.report_count == 0 {
            return None;
        }
        let Some(slot) = self.reports.get_mut(self.report_read_index) else {
            self.report_overflows = self.report_overflows.saturating_add(1);
            return None;
        };
        let report = slot.take();
        if report.is_some() {
            self.report_read_index = (self.report_read_index + 1) % SR_DIAGNOSTIC_REPORT_CAPACITY;
            self.report_count -= 1;
        } else {
            self.report_overflows = self.report_overflows.saturating_add(1);
        }
        report
    }

    /// Reports whether at least one completed or early-close payload is
    /// waiting. This permits the application facade to reserve notification
    /// capacity before consuming the fixed core report queue.
    pub const fn has_report(&self) -> bool {
        self.report_count != 0
    }

    /// Number of reports dropped because the fixed queue was not drained.
    pub const fn report_overflows(&self) -> u32 {
        self.report_overflows
    }

    /// Number of timeout-related messages in the active partial window.
    pub const fn observed_samples(&self) -> u32 {
        self.observed_samples
    }

    /// Current `Trtd` counters, excluding already queued reports.
    pub const fn trtd_counters(&self) -> [u32; MAX_TIMING_BUCKETS] {
        self.trtd_counters
    }

    /// Current `Talive` counters, excluding already queued reports.
    pub const fn talive_counters(&self) -> [u32; MAX_TIMING_BUCKETS] {
        self.talive_counters
    }

    /// Whether an established-connection measurement window is active.
    pub const fn connection_active(&self) -> bool {
        self.connection_active
    }

    fn enqueue_current_report(
        &mut self,
        window_end: SrTimingWindowEnd,
        error_counters: ProtocolErrorCounters,
    ) {
        if self.report_count >= SR_DIAGNOSTIC_REPORT_CAPACITY {
            self.report_overflows = self.report_overflows.saturating_add(1);
            return;
        }
        let report = SrTimingDiagnosticReport {
            window_end,
            n_diag_window: self.n_diag_window,
            observed_samples: self.observed_samples,
            boundaries: self.boundaries,
            trtd_counters: self.trtd_counters,
            talive_counters: self.talive_counters,
            error_counters,
        };
        let Some(slot) = self.reports.get_mut(self.report_write_index) else {
            self.report_overflows = self.report_overflows.saturating_add(1);
            return;
        };
        *slot = Some(report);
        self.report_write_index = (self.report_write_index + 1) % SR_DIAGNOSTIC_REPORT_CAPACITY;
        self.report_count += 1;
    }

    fn clear_current_window(&mut self) {
        self.observed_samples = 0;
        self.trtd_counters.fill(0);
        self.talive_counters.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boundaries() -> TimingBucketBoundaries {
        TimingBucketBoundaries::try_new(100, &[10, 20, 100]).unwrap()
    }

    fn active_diagnostics(window: u32) -> SrTimingDiagnostics {
        let mut diagnostics = SrTimingDiagnostics::try_new(window, boundaries()).unwrap();
        diagnostics.start_connection();
        diagnostics
    }

    #[test]
    fn configuration_rejects_invalid_window_and_boundary_sets() {
        assert_eq!(
            SrTimingDiagnostics::try_new(0, boundaries()).err(),
            Some(SrDiagnosticConfigError::InvalidWindowSize)
        );
        assert_eq!(
            SrTimingDiagnostics::try_new(MAX_DIAGNOSTIC_WINDOW + 1, boundaries()).err(),
            Some(SrDiagnosticConfigError::InvalidWindowSize)
        );
        assert_eq!(
            TimingBucketBoundaries::try_new(0, &[0]),
            Err(SrDiagnosticConfigError::InvalidMaximumAge)
        );
        assert_eq!(
            TimingBucketBoundaries::try_new(100, &[]),
            Err(SrDiagnosticConfigError::InvalidBucketCount)
        );
        assert_eq!(
            TimingBucketBoundaries::try_new(100, &[10, 10, 100]),
            Err(SrDiagnosticConfigError::NonIncreasingBoundary)
        );
        assert_eq!(
            TimingBucketBoundaries::try_new(100, &[10, 20, 99]),
            Err(SrDiagnosticConfigError::FinalBoundaryDoesNotMatchMaximumAge)
        );
        assert_eq!(
            TimingBucketBoundaries::try_new(100, &[1, 2, 3, 4, 5, 6, 7, 8, 100]),
            Err(SrDiagnosticConfigError::InvalidBucketCount)
        );
    }

    #[test]
    fn inclusive_bucket_boundaries_are_exact_for_both_distributions() {
        let mut diagnostics = active_diagnostics(6);
        let samples = [
            TimeoutTimingSample {
                trtd_ms: 0,
                talive_ms: 100,
            },
            TimeoutTimingSample {
                trtd_ms: 10,
                talive_ms: 21,
            },
            TimeoutTimingSample {
                trtd_ms: 11,
                talive_ms: 20,
            },
            TimeoutTimingSample {
                trtd_ms: 20,
                talive_ms: 11,
            },
            TimeoutTimingSample {
                trtd_ms: 21,
                talive_ms: 10,
            },
            TimeoutTimingSample {
                trtd_ms: 100,
                talive_ms: 0,
            },
        ];
        for sample in samples {
            diagnostics
                .observe_timeout_related(sample, ProtocolErrorCounters::default())
                .unwrap();
        }

        let report = diagnostics.take_report().unwrap();
        assert_eq!(report.window_end, SrTimingWindowEnd::Complete);
        assert_eq!(report.observed_samples, 6);
        assert_eq!(report.trtd_counters, [2, 2, 2, 0, 0, 0, 0, 0]);
        assert_eq!(report.talive_counters, [2, 2, 2, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn count_bounded_completion_queues_report_and_resets_next_window() {
        let mut diagnostics = active_diagnostics(2);
        diagnostics
            .observe_timeout_related(
                TimeoutTimingSample {
                    trtd_ms: 5,
                    talive_ms: 15,
                },
                ProtocolErrorCounters::default(),
            )
            .unwrap();
        assert_eq!(diagnostics.observed_samples(), 1);
        assert_eq!(diagnostics.take_report(), None);

        let errors = ProtocolErrorCounters {
            ec_safety: 3,
            ..ProtocolErrorCounters::default()
        };
        diagnostics
            .observe_timeout_related(
                TimeoutTimingSample {
                    trtd_ms: 25,
                    talive_ms: 100,
                },
                errors,
            )
            .unwrap();
        assert_eq!(diagnostics.observed_samples(), 0);
        assert_eq!(diagnostics.trtd_counters(), [0; MAX_TIMING_BUCKETS]);
        assert_eq!(diagnostics.talive_counters(), [0; MAX_TIMING_BUCKETS]);

        let report = diagnostics.take_report().unwrap();
        assert_eq!(report.observed_samples, 2);
        assert_eq!(report.error_counters.ec_safety, 3);
        assert_eq!(report.trtd_counters, [1, 0, 1, 0, 0, 0, 0, 0]);
        assert_eq!(report.talive_counters, [0, 1, 1, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn early_close_reports_partial_window_once_and_reopen_starts_clean() {
        let mut diagnostics = active_diagnostics(3);
        diagnostics
            .observe_timeout_related(
                TimeoutTimingSample {
                    trtd_ms: 20,
                    talive_ms: 21,
                },
                ProtocolErrorCounters::default(),
            )
            .unwrap();
        diagnostics.close_connection(ProtocolErrorCounters {
            ec_sn: 2,
            ..ProtocolErrorCounters::default()
        });
        diagnostics.close_connection(ProtocolErrorCounters::default());

        let partial = diagnostics.take_report().unwrap();
        assert_eq!(partial.window_end, SrTimingWindowEnd::EarlyConnectionClose);
        assert_eq!(partial.observed_samples, 1);
        assert_eq!(partial.error_counters.ec_sn, 2);
        assert_eq!(diagnostics.take_report(), None);
        assert!(!diagnostics.connection_active());

        diagnostics.start_connection();
        assert!(diagnostics.connection_active());
        assert_eq!(diagnostics.observed_samples(), 0);
        assert_eq!(diagnostics.trtd_counters(), [0; MAX_TIMING_BUCKETS]);
    }

    #[test]
    fn close_before_first_sample_still_reports_current_zero_counters() {
        let mut diagnostics = active_diagnostics(3);
        diagnostics.close_connection(ProtocolErrorCounters::default());

        let report = diagnostics.take_report().unwrap();
        assert_eq!(report.window_end, SrTimingWindowEnd::EarlyConnectionClose);
        assert_eq!(report.observed_samples, 0);
        assert_eq!(report.trtd_counters, [0; MAX_TIMING_BUCKETS]);
        assert_eq!(report.talive_counters, [0; MAX_TIMING_BUCKETS]);
    }

    #[test]
    fn timestamp_calculation_is_wrapping_safe() {
        let sample = TimeoutTimingSample::from_timestamps(3, 2, u32::MAX - 5, u32::MAX - 2);
        assert_eq!(sample.trtd_ms, 11);
        assert_eq!(sample.talive_ms, 6);
    }

    #[test]
    fn out_of_range_or_inactive_samples_do_not_modify_counters() {
        let mut diagnostics = SrTimingDiagnostics::try_new(2, boundaries()).unwrap();
        assert_eq!(
            diagnostics.observe_timeout_related(
                TimeoutTimingSample {
                    trtd_ms: 1,
                    talive_ms: 1,
                },
                ProtocolErrorCounters::default(),
            ),
            Err(SrDiagnosticObservationError::ConnectionNotActive)
        );
        diagnostics.start_connection();
        assert_eq!(
            diagnostics.observe_timeout_related(
                TimeoutTimingSample {
                    trtd_ms: 101,
                    talive_ms: 1,
                },
                ProtocolErrorCounters::default(),
            ),
            Err(SrDiagnosticObservationError::SampleOutsideMaximumAge)
        );
        assert_eq!(diagnostics.observed_samples(), 0);
        assert_eq!(diagnostics.trtd_counters(), [0; MAX_TIMING_BUCKETS]);
    }

    #[test]
    fn counters_and_report_overflow_saturate_without_panicking() {
        let mut diagnostics = active_diagnostics(1);
        diagnostics.trtd_counters[0] = u32::MAX;
        diagnostics.talive_counters[0] = u32::MAX;
        diagnostics
            .observe_timeout_related(
                TimeoutTimingSample {
                    trtd_ms: 1,
                    talive_ms: 1,
                },
                ProtocolErrorCounters::default(),
            )
            .unwrap();
        let saturated = diagnostics.take_report().unwrap();
        assert_eq!(saturated.trtd_counters[0], u32::MAX);
        assert_eq!(saturated.talive_counters[0], u32::MAX);

        for _ in 0..3 {
            diagnostics
                .observe_timeout_related(
                    TimeoutTimingSample {
                        trtd_ms: 1,
                        talive_ms: 1,
                    },
                    ProtocolErrorCounters::default(),
                )
                .unwrap();
        }
        assert_eq!(diagnostics.report_overflows(), 1);
        diagnostics.report_overflows = u32::MAX;
        diagnostics
            .observe_timeout_related(
                TimeoutTimingSample {
                    trtd_ms: 1,
                    talive_ms: 1,
                },
                ProtocolErrorCounters::default(),
            )
            .unwrap();
        assert_eq!(diagnostics.report_overflows(), u32::MAX);
    }
}
