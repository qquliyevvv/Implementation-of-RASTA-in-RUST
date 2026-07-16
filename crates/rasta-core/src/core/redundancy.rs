//! DIN redundancy-layer framing, integrity, sequencing, and channel deduplication.
//!
//! The layer sends one outer frame on each enabled physical channel and
//! delivers at most one in-sequence payload to the Safety and Retransmission
//! layer. All reordering and diagnostic storage is fixed-capacity.

use crate::core::config::{
    MAX_REDUNDANCY_DIAGNOSTIC_WINDOW, RedundancyCheckCode, RedundancyConfig,
};
use rasta_platform::{ChannelId, Transport, TransportError};

const MAX_FRAME_SIZE: usize = 520;
const MAX_PAYLOAD_SIZE: usize = 512;
const DEFER_CAPACITY: usize = 4;
const DIAGNOSTIC_CAPACITY: usize = DEFER_CAPACITY * 10;
const _: [(); DIAGNOSTIC_CAPACITY] = [(); MAX_REDUNDANCY_DIAGNOSTIC_WINDOW as usize];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Lifecycle state of the outer redundancy layer (DIN figure 14).
pub enum RedundancyState {
    /// Channel processing is stopped and send requests fail.
    Closed,
    /// Enabled channels may send and receive redundancy frames.
    Up,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Result of attempting one physical-channel copy of a redundant send.
pub enum ChannelSendStatus {
    /// The adapter accepted the complete outer frame.
    Sent,
    /// The project did not enable this channel.
    Disabled,
    /// The enabled adapter rejected the frame with the enclosed error.
    Failed(TransportError),
}

/// Per-channel result of one `f_sendData()` invocation.
///
/// A partial success is a successful redundant-channel transmission: the
/// sequence number is consumed because at least one configured transport
/// channel put the PDU on the wire. The failed channel remains explicit so the
/// caller can issue the diagnostic notification required by DIN 6.6.3.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedundancySendOutcome {
    /// Result for the first configured physical channel.
    pub channel_a: ChannelSendStatus,
    /// Result for the second configured physical channel.
    pub channel_b: ChannelSendStatus,
}

impl RedundancySendOutcome {
    fn any_channel_sent(self) -> bool {
        matches!(self.channel_a, ChannelSendStatus::Sent)
            || matches!(self.channel_b, ChannelSendStatus::Sent)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Failure of the redundancy-layer `f_sendData()` operation.
pub enum RedundancySendError {
    /// The redundancy layer is closed.
    Closed,
    /// Neither transport adapter is enabled.
    NoEnabledChannel,
    /// The payload could not be represented as a bounded outer frame.
    Framing(TransportError),
    /// Every enabled channel failed; the per-channel causes are retained.
    NoChannelSucceeded(RedundancySendOutcome),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// Saturating fault and suppression counters for redundancy processing.
pub struct RedundancyErrorCounters {
    /// Frames discarded because their configured CRC did not match.
    pub checksum_failures: u32,
    /// Frames discarded for an invalid declared, actual, or payload length.
    pub length_failures: u32,
    /// Duplicate, stale, implausibly distant, or otherwise rejected sequences.
    pub sequence_rejections: u32,
    /// Valid future frames discarded because all defer slots were occupied.
    pub defer_overflows: u32,
    /// Completed or in-progress diagnostic data lost to fixed-capacity pressure.
    pub diagnostic_overflows: u32,
    /// Additional physical-channel copies suppressed after first delivery.
    pub suppressed_channel_copies: u32,
    /// Per-channel adapter send-failure counts, indexed as channel A/B.
    pub transport_send_failures: [u32; 2],
    /// Per-channel adapter receive-failure counts, indexed as channel A/B.
    pub transport_receive_failures: [u32; 2],
    /// Invalid diagnostic-window or all-disabled transport configurations seen.
    pub invalid_configurations: u32,
}

/// Counters for one active or completed DIN redundancy diagnostic window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedundancyChannelDiagnostics {
    /// Valid frames observed on this channel during the window.
    pub received_packets: u32,
    /// Expected channel copies absent or delayed beyond `T_SEQ`.
    pub n_missed: u32,
    /// Sum of paired-channel arrival delays in milliseconds.
    pub t_drift: u64,
    /// Sum of squared paired-channel arrival delays in milliseconds squared.
    pub t_drift2: u64,
}

/// One completed, count-bounded Ndiagnosis measurement window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedundancyDiagnosticReport {
    /// Configured number of distinct first arrivals closing this window.
    pub n_diagnosis: u32,
    /// Physical adapter identities, indexed as channel A/B.
    pub channel_ids: [ChannelId; 2],
    /// Whether each channel was enabled while the report was generated.
    pub enabled_channels: [bool; 2],
    /// Per-channel counters for the completed measurement window.
    pub channels: [RedundancyChannelDiagnostics; 2],
}

#[derive(Clone, Copy)]
struct DeferredFrame {
    sequence: u32,
    receipt_time: u32,
    payload: [u8; MAX_PAYLOAD_SIZE],
    payload_len: usize,
}

#[derive(Clone, Copy)]
struct DiagnosticReceipt {
    sequence: u32,
    first_receipt_time: u32,
    seen_channels: u8,
}

/// Fixed-memory two-channel redundancy protocol engine.
///
/// `T1` and `T2` are the physical channel adapters. A valid project enables at
/// least one adapter and configures `Ndiagnosis` within
/// [`Self::MAX_N_DIAGNOSIS`]. The constructor records invalid configurations
/// diagnostically; send/receive calls still fail explicitly when no channel is
/// usable.
pub struct RedundancyLayer<T1: Transport, T2: Transport> {
    transport_a: T1,
    transport_b: T2,
    config: RedundancyConfig,
    state: RedundancyState,
    tx_seq: u32,
    seq_rx: u32,
    pending_expected: Option<DeferredFrame>,
    deferred: [Option<DeferredFrame>; DEFER_CAPACITY],
    diagnostic_receipts: [Option<DiagnosticReceipt>; DIAGNOSTIC_CAPACITY],
    diagnostic_first_arrivals: u32,
    diagnostic_unique_receipts: [u32; 2],
    completed_diagnostic_report: Option<RedundancyDiagnosticReport>,
    last_send_outcome: Option<RedundancySendOutcome>,
    /// Lifetime redundancy-layer fault counters.
    pub error_counters: RedundancyErrorCounters,
    /// Counters for the currently accumulating diagnostic window.
    pub channel_diagnostics: [RedundancyChannelDiagnostics; 2],
}

impl<T1: Transport, T2: Transport> RedundancyLayer<T1, T2> {
    /// Bytes in the outer frame header: length, reserve, and sequence.
    pub const HEADER_SIZE: usize = 8;
    /// Maximum complete outer frame size, including CRC.
    pub const MAX_FRAME_SIZE: usize = MAX_FRAME_SIZE;
    /// Maximum Safety and Retransmission PDU accepted as outer payload.
    pub const MAX_PAYLOAD_SIZE: usize = MAX_PAYLOAD_SIZE;
    /// Number of future out-of-order frames retained while waiting for a gap.
    pub const DEFER_CAPACITY: usize = DEFER_CAPACITY;
    /// Maximum supported count-bounded redundancy diagnostic window.
    pub const MAX_N_DIAGNOSIS: u32 = MAX_REDUNDANCY_DIAGNOSTIC_WINDOW;
    const MAX_FORWARD_DISTANCE: u32 = (DEFER_CAPACITY as u32) * 10;

    /// Creates an open redundancy layer over two transport adapters.
    ///
    /// Sequence spaces start at zero. Invalid `Ndiagnosis` or an all-disabled
    /// transport set increments [`RedundancyErrorCounters::invalid_configurations`];
    /// callers can inspect the dedicated validation methods before use.
    pub fn with_config(transport_a: T1, transport_b: T2, config: RedundancyConfig) -> Self {
        let diagnostics_valid = (1..=Self::MAX_N_DIAGNOSIS).contains(&config.n_diagnose);
        let transports_valid = transport_a.is_enabled() || transport_b.is_enabled();
        Self {
            transport_a,
            transport_b,
            config,
            // Construction is the application-level OpenConnection service.
            state: RedundancyState::Up,
            tx_seq: 0,
            seq_rx: 0,
            pending_expected: None,
            deferred: [None; DEFER_CAPACITY],
            diagnostic_receipts: [None; DIAGNOSTIC_CAPACITY],
            diagnostic_first_arrivals: 0,
            diagnostic_unique_receipts: [0; 2],
            completed_diagnostic_report: None,
            last_send_outcome: None,
            error_counters: RedundancyErrorCounters {
                invalid_configurations: u32::from(!diagnostics_valid)
                    .saturating_add(u32::from(!transports_valid)),
                ..RedundancyErrorCounters::default()
            },
            channel_diagnostics: [RedundancyChannelDiagnostics::default(); 2],
        }
    }

    /// Returns the current redundancy lifecycle state.
    pub fn state(&self) -> RedundancyState {
        self.state
    }

    /// Reports whether `Ndiagnosis` fits the fixed diagnostic capacity.
    pub fn diagnostics_configuration_valid(&self) -> bool {
        (1..=Self::MAX_N_DIAGNOSIS).contains(&self.config.n_diagnose)
    }

    /// Returns the stable identities of channel A and channel B.
    pub fn transport_channel_ids(&self) -> [ChannelId; 2] {
        [self.transport_a.channel_id(), self.transport_b.channel_id()]
    }

    /// Returns whether channel A and channel B are enabled.
    pub fn enabled_channels(&self) -> [bool; 2] {
        [self.transport_a.is_enabled(), self.transport_b.is_enabled()]
    }

    /// Reports whether at least one physical channel is enabled.
    pub fn transport_configuration_valid(&self) -> bool {
        self.transport_a.is_enabled() || self.transport_b.is_enabled()
    }

    /// Figure 14 `open` event. Reopening an already-up channel is a no-op.
    pub fn open(&mut self) {
        if self.state == RedundancyState::Closed {
            self.f_init();
        }
    }

    /// Figure 14 `close` event and Figure 17 `f_cleanup()`.
    pub fn close(&mut self) {
        if self.state == RedundancyState::Up {
            self.f_cleanup();
            self.state = RedundancyState::Closed;
        }
    }

    /// Starts a new redundancy session. Both sequence spaces and the outer
    /// defer queue belong to the session and must not survive a reconnect.
    pub fn reset_session(&mut self) {
        self.f_cleanup();
        self.f_init();
    }

    fn f_init(&mut self) {
        self.state = RedundancyState::Up;
        self.tx_seq = 0;
        self.seq_rx = 0;
        self.pending_expected = None;
        self.deferred.fill(None);
        self.diagnostic_receipts.fill(None);
        self.diagnostic_first_arrivals = 0;
        self.diagnostic_unique_receipts = [0; 2];
        self.completed_diagnostic_report = None;
        self.last_send_outcome = None;
        self.channel_diagnostics = [RedundancyChannelDiagnostics::default(); 2];
    }

    fn f_cleanup(&mut self) {
        self.pending_expected = None;
        self.deferred.fill(None);
        self.diagnostic_receipts.fill(None);
        self.diagnostic_first_arrivals = 0;
        self.diagnostic_unique_receipts = [0; 2];
        self.completed_diagnostic_report = None;
        self.last_send_outcome = None;
        self.channel_diagnostics = [RedundancyChannelDiagnostics::default(); 2];
    }

    /// Takes the oldest unconsumed completed diagnostic report.
    ///
    /// Returns `None` until `Ndiagnosis` distinct first arrivals complete a
    /// window. Only one completed report is retained at a time.
    pub fn take_diagnostic_report(&mut self) -> Option<RedundancyDiagnosticReport> {
        self.completed_diagnostic_report.take()
    }

    /// Returns the latest per-channel send result without consuming it.
    pub fn last_send_outcome(&self) -> Option<RedundancySendOutcome> {
        self.last_send_outcome
    }

    /// Compatibility entry point. Use `send_with_outcome` when the caller
    /// needs per-channel availability diagnostics.
    pub fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        self.send_with_outcome(data)
            .map(|_| ())
            .map_err(|error| match error {
                RedundancySendError::Closed => TransportError::SendFailed,
                RedundancySendError::NoEnabledChannel => TransportError::SendFailed,
                RedundancySendError::Framing(error) => error,
                RedundancySendError::NoChannelSucceeded(_) => TransportError::SendFailed,
            })
    }

    /// Figure 19 `f_sendData()` with an explicit result for each channel.
    ///
    /// The input must not exceed [`Self::MAX_PAYLOAD_SIZE`] after framing and
    /// the configured CRC. The transmit sequence advances exactly once if at
    /// least one enabled channel succeeds; partial success is returned as
    /// `Ok`. Closure, framing, configuration, and total channel failure are
    /// distinguished by [`RedundancySendError`].
    pub fn send_with_outcome(
        &mut self,
        data: &[u8],
    ) -> Result<RedundancySendOutcome, RedundancySendError> {
        if self.state == RedundancyState::Closed {
            return Err(RedundancySendError::Closed);
        }
        let [channel_a_enabled, channel_b_enabled] = self.enabled_channels();
        if !channel_a_enabled && !channel_b_enabled {
            self.last_send_outcome = Some(RedundancySendOutcome {
                channel_a: ChannelSendStatus::Disabled,
                channel_b: ChannelSendStatus::Disabled,
            });
            return Err(RedundancySendError::NoEnabledChannel);
        }
        let mut buffer = [0u8; MAX_FRAME_SIZE];
        let total_len = data
            .len()
            .checked_add(Self::HEADER_SIZE)
            .and_then(|length| length.checked_add(self.config.check_code_len()))
            .ok_or(RedundancySendError::Framing(TransportError::BufferTooSmall))?;
        if total_len > buffer.len() {
            return Err(RedundancySendError::Framing(TransportError::BufferTooSmall));
        }

        let total_len_u16 = u16::try_from(total_len)
            .map_err(|_| RedundancySendError::Framing(TransportError::BufferTooSmall))?;
        buffer
            .get_mut(0..2)
            .ok_or(RedundancySendError::Framing(TransportError::BufferTooSmall))?
            .copy_from_slice(&total_len_u16.to_le_bytes());
        buffer
            .get_mut(2..4)
            .ok_or(RedundancySendError::Framing(TransportError::BufferTooSmall))?
            .copy_from_slice(&0u16.to_le_bytes());
        buffer
            .get_mut(4..8)
            .ok_or(RedundancySendError::Framing(TransportError::BufferTooSmall))?
            .copy_from_slice(&self.tx_seq.to_le_bytes());

        let data_end = Self::HEADER_SIZE
            .checked_add(data.len())
            .ok_or(RedundancySendError::Framing(TransportError::BufferTooSmall))?;
        buffer
            .get_mut(Self::HEADER_SIZE..data_end)
            .ok_or(RedundancySendError::Framing(TransportError::BufferTooSmall))?
            .copy_from_slice(data);
        self.write_check_code(&mut buffer, data_end, total_len)
            .map_err(RedundancySendError::Framing)?;

        let frame = buffer
            .get(..total_len)
            .ok_or(RedundancySendError::Framing(TransportError::BufferTooSmall))?;
        let outcome = RedundancySendOutcome {
            channel_a: if channel_a_enabled {
                self.transport_a
                    .send(frame)
                    .map_or_else(ChannelSendStatus::Failed, |()| ChannelSendStatus::Sent)
            } else {
                ChannelSendStatus::Disabled
            },
            channel_b: if channel_b_enabled {
                self.transport_b
                    .send(frame)
                    .map_or_else(ChannelSendStatus::Failed, |()| ChannelSendStatus::Sent)
            } else {
                ChannelSendStatus::Disabled
            },
        };
        self.last_send_outcome = Some(outcome);
        // Both transport calls have now completed. Bookkeeping from this
        // point must be total: once either adapter accepted the frame, no
        // internal operation may reclassify that on-wire transmission as an
        // error. Destructuring the fixed A/B counters removes indexing and
        // therefore removes every fallible post-send path.
        let [channel_a_failures, channel_b_failures] =
            &mut self.error_counters.transport_send_failures;
        if matches!(outcome.channel_a, ChannelSendStatus::Failed(_)) {
            *channel_a_failures = channel_a_failures.saturating_add(1);
        }
        if matches!(outcome.channel_b, ChannelSendStatus::Failed(_)) {
            *channel_b_failures = channel_b_failures.saturating_add(1);
        }
        if !outcome.any_channel_sent() {
            return Err(RedundancySendError::NoChannelSucceeded(outcome));
        }
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(outcome)
    }

    /// Compatibility entry point for callers that do not supervise T_SEQ.
    /// Protocol connections use `receive_at` with their monotonic clock.
    pub fn receive(&mut self, output: &mut [u8]) -> Result<usize, TransportError> {
        self.receive_at(output, 0, u32::MAX)
    }

    /// Polls both physical channels and returns at most one in-order payload.
    ///
    /// `now_ms` is a wrapping monotonic timestamp and `t_seq` bounds how long
    /// a sequence gap may defer later valid frames. A return value of zero
    /// means no payload is ready. The method verifies length and CRC, suppresses
    /// duplicate channel copies, and never bypasses the outer sequence layer.
    /// Adapter failures and an undersized `output` are returned as
    /// [`TransportError`].
    pub fn receive_at(
        &mut self,
        output: &mut [u8],
        now_ms: u32,
        t_seq: u32,
    ) -> Result<usize, TransportError> {
        if self.state == RedundancyState::Closed {
            return Ok(0);
        }
        let enabled_channels = self.enabled_channels();
        let [channel_a_enabled, channel_b_enabled] = enabled_channels;
        if !channel_a_enabled && !channel_b_enabled {
            return Err(TransportError::ReceiveFailed);
        }
        match self.deliver_pending_expected(output) {
            Ok(Some(length)) => {
                self.complete_diagnostic_window()?;
                return Ok(length);
            }
            Ok(None) => {}
            Err(error) => {
                self.complete_diagnostic_window()?;
                return Err(error);
            }
        }
        match self.deliver_expected_deferred(output) {
            Ok(Some(length)) => {
                self.complete_diagnostic_window()?;
                return Ok(length);
            }
            Ok(None) => {}
            Err(error) => {
                self.complete_diagnostic_window()?;
                return Err(error);
            }
        }

        let mut frame = [0u8; MAX_FRAME_SIZE];
        let mut receive_error = None;
        let mut delivered_length = None;
        for (channel, enabled) in enabled_channels.into_iter().enumerate() {
            if !enabled {
                continue;
            }
            let received = if channel == 0 {
                self.transport_a.receive(&mut frame)
            } else {
                self.transport_b.receive(&mut frame)
            };
            match received {
                Ok(0) => {}
                Ok(bytes_read) => {
                    if bytes_read > frame.len() {
                        self.error_counters.length_failures =
                            self.error_counters.length_failures.saturating_add(1);
                        continue;
                    }
                    let Some((sequence, payload_start, payload_end)) =
                        self.validate_frame(&frame, bytes_read)?
                    else {
                        continue;
                    };
                    let payload = frame
                        .get(payload_start..payload_end)
                        .ok_or(TransportError::BufferTooSmall)?;
                    self.observe_valid_frame(sequence, channel, now_ms, t_seq)?;
                    let accepted = self.accept_valid_frame(
                        sequence,
                        payload,
                        now_ms,
                        output,
                        delivered_length.is_none(),
                    );
                    match accepted {
                        Ok(Some(length)) => delivered_length = Some(length),
                        Ok(None) => {}
                        Err(error) => {
                            self.complete_diagnostic_window()?;
                            return Err(error);
                        }
                    }
                }
                Err(error) => {
                    if error == TransportError::BufferTooSmall {
                        self.error_counters.length_failures =
                            self.error_counters.length_failures.saturating_add(1);
                    }
                    let failure_count = self
                        .error_counters
                        .transport_receive_failures
                        .get_mut(channel)
                        .ok_or(TransportError::ReceiveFailed)?;
                    *failure_count = failure_count.saturating_add(1);
                    if receive_error.is_none() {
                        receive_error = Some(error);
                    }
                }
            }
        }

        self.complete_diagnostic_window()?;

        if let Some(length) = delivered_length {
            return Ok(length);
        }

        // A frame that closes the gap may already be waiting in either
        // transport when T_SEQ expires. Poll both channels before deciding to
        // skip the gap so that such a frame wins over timeout recovery.
        if self.defer_timeout_expired(now_ms, t_seq)
            && let Some(sequence) = self.smallest_deferred_sequence()
        {
            self.seq_rx = sequence;
            if let Some(length) = self.deliver_expected_deferred(output)? {
                return Ok(length);
            }
        }

        receive_error.map_or(Ok(0), Err)
    }

    fn validate_frame(
        &mut self,
        frame: &[u8],
        bytes_read: usize,
    ) -> Result<Option<(u32, usize, usize)>, TransportError> {
        let check_len = self.config.check_code_len();
        let minimum_length = Self::HEADER_SIZE
            .checked_add(check_len)
            .ok_or(TransportError::BufferTooSmall)?;
        if bytes_read < minimum_length {
            self.error_counters.length_failures =
                self.error_counters.length_failures.saturating_add(1);
            return Ok(None);
        }

        let length_bytes: [u8; 2] = frame
            .get(0..2)
            .ok_or(TransportError::BufferTooSmall)?
            .try_into()
            .map_err(|_| TransportError::BufferTooSmall)?;
        let declared_len = u16::from_le_bytes(length_bytes) as usize;
        if declared_len != bytes_read {
            self.error_counters.length_failures =
                self.error_counters.length_failures.saturating_add(1);
            return Ok(None);
        }
        if !self.check_code_matches(frame, declared_len)? {
            self.error_counters.checksum_failures =
                self.error_counters.checksum_failures.saturating_add(1);
            return Ok(None);
        }
        // DIN 6.3.3 requires transmitters to initialise Reserve to zero but
        // explicitly forbids receivers from checking its value.

        let sequence_bytes: [u8; 4] = frame
            .get(4..8)
            .ok_or(TransportError::BufferTooSmall)?
            .try_into()
            .map_err(|_| TransportError::BufferTooSmall)?;
        let sequence = u32::from_le_bytes(sequence_bytes);
        let payload_end = declared_len
            .checked_sub(check_len)
            .ok_or(TransportError::BufferTooSmall)?;
        if payload_end == Self::HEADER_SIZE {
            self.error_counters.length_failures =
                self.error_counters.length_failures.saturating_add(1);
            return Ok(None);
        }
        Ok(Some((sequence, Self::HEADER_SIZE, payload_end)))
    }

    fn accept_valid_frame(
        &mut self,
        sequence: u32,
        payload: &[u8],
        now_ms: u32,
        output: &mut [u8],
        deliver_now: bool,
    ) -> Result<Option<usize>, TransportError> {
        if self.seq_rx == 0 && self.tx_seq == 0 && sequence != 0 {
            self.error_counters.sequence_rejections =
                self.error_counters.sequence_rejections.saturating_add(1);
            return Ok(None);
        }

        if sequence == self.seq_rx {
            if !deliver_now || output.len() < payload.len() {
                self.pending_expected = Some(Self::stored_frame(sequence, payload, now_ms)?);
                if !deliver_now {
                    return Ok(None);
                }
                return Err(TransportError::BufferTooSmall);
            }
            self.copy_payload(payload, output)?;
            self.seq_rx = self.seq_rx.wrapping_add(1);
            return Ok(Some(payload.len()));
        }

        let distance = sequence.wrapping_sub(self.seq_rx);
        if distance == 0 || distance >= 0x8000_0000 || distance > Self::MAX_FORWARD_DISTANCE {
            self.error_counters.sequence_rejections =
                self.error_counters.sequence_rejections.saturating_add(1);
            return Ok(None);
        }
        if self
            .deferred
            .iter()
            .flatten()
            .any(|entry| entry.sequence == sequence)
        {
            self.error_counters.sequence_rejections =
                self.error_counters.sequence_rejections.saturating_add(1);
            return Ok(None);
        }
        let Some(slot) = self.deferred.iter_mut().find(|slot| slot.is_none()) else {
            self.error_counters.defer_overflows =
                self.error_counters.defer_overflows.saturating_add(1);
            return Ok(None);
        };
        *slot = Some(Self::stored_frame(sequence, payload, now_ms)?);
        Ok(None)
    }

    fn stored_frame(
        sequence: u32,
        payload: &[u8],
        receipt_time: u32,
    ) -> Result<DeferredFrame, TransportError> {
        if payload.len() > MAX_PAYLOAD_SIZE {
            return Err(TransportError::BufferTooSmall);
        }
        let mut stored_payload = [0u8; MAX_PAYLOAD_SIZE];
        stored_payload
            .get_mut(..payload.len())
            .ok_or(TransportError::BufferTooSmall)?
            .copy_from_slice(payload);
        Ok(DeferredFrame {
            sequence,
            receipt_time,
            payload: stored_payload,
            payload_len: payload.len(),
        })
    }

    fn deliver_pending_expected(
        &mut self,
        output: &mut [u8],
    ) -> Result<Option<usize>, TransportError> {
        let Some(entry) = self.pending_expected else {
            return Ok(None);
        };
        if entry.sequence != self.seq_rx {
            return Err(TransportError::ReceiveFailed);
        }
        let payload = entry
            .payload
            .get(..entry.payload_len)
            .ok_or(TransportError::BufferTooSmall)?;
        self.copy_payload(payload, output)?;
        self.pending_expected = None;
        self.seq_rx = self.seq_rx.wrapping_add(1);
        Ok(Some(entry.payload_len))
    }

    fn deliver_expected_deferred(
        &mut self,
        output: &mut [u8],
    ) -> Result<Option<usize>, TransportError> {
        let Some(slot_index) = self.deferred.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|entry| entry.sequence == self.seq_rx)
        }) else {
            return Ok(None);
        };
        let entry = self
            .deferred
            .get(slot_index)
            .copied()
            .flatten()
            .ok_or(TransportError::BufferTooSmall)?;
        let payload = entry
            .payload
            .get(..entry.payload_len)
            .ok_or(TransportError::BufferTooSmall)?;
        self.copy_payload(payload, output)?;
        *self
            .deferred
            .get_mut(slot_index)
            .ok_or(TransportError::ReceiveFailed)? = None;
        self.seq_rx = self.seq_rx.wrapping_add(1);
        Ok(Some(entry.payload_len))
    }

    fn defer_timeout_expired(&self, now_ms: u32, t_seq: u32) -> bool {
        self.deferred
            .iter()
            .flatten()
            .any(|entry| now_ms.wrapping_sub(entry.receipt_time) > t_seq)
    }

    fn smallest_deferred_sequence(&self) -> Option<u32> {
        self.deferred
            .iter()
            .flatten()
            .min_by_key(|entry| entry.sequence.wrapping_sub(self.seq_rx))
            .map(|entry| entry.sequence)
    }

    fn copy_payload(&self, payload: &[u8], output: &mut [u8]) -> Result<(), TransportError> {
        output
            .get_mut(..payload.len())
            .ok_or(TransportError::BufferTooSmall)?
            .copy_from_slice(payload);
        Ok(())
    }

    fn observe_valid_frame(
        &mut self,
        sequence: u32,
        channel: usize,
        now_ms: u32,
        t_seq: u32,
    ) -> Result<(), TransportError> {
        if !self.diagnostics_configuration_valid() {
            return Ok(());
        }
        self.channel_diagnostics
            .get(channel)
            .ok_or(TransportError::ReceiveFailed)?;
        self.diagnostic_unique_receipts
            .get(channel)
            .ok_or(TransportError::ReceiveFailed)?;
        let channel_shift = u32::try_from(channel).map_err(|_| TransportError::ReceiveFailed)?;
        let channel_bit = 1u8
            .checked_shl(channel_shift)
            .ok_or(TransportError::ReceiveFailed)?;

        if let Some(index) = self.diagnostic_receipts.iter().position(|receipt| {
            receipt
                .as_ref()
                .is_some_and(|receipt| receipt.sequence == sequence)
        }) {
            let mut receipt = self
                .diagnostic_receipts
                .get(index)
                .copied()
                .flatten()
                .ok_or(TransportError::ReceiveFailed)?;
            if receipt.seen_channels & channel_bit != 0 {
                self.error_counters.suppressed_channel_copies = self
                    .error_counters
                    .suppressed_channel_copies
                    .saturating_add(1);
                return Ok(());
            }

            receipt.seen_channels |= channel_bit;
            self.error_counters.suppressed_channel_copies = self
                .error_counters
                .suppressed_channel_copies
                .saturating_add(1);
            let channel_diagnostics = self
                .channel_diagnostics
                .get_mut(channel)
                .ok_or(TransportError::ReceiveFailed)?;
            channel_diagnostics.received_packets =
                channel_diagnostics.received_packets.saturating_add(1);
            let unique_receipts = self
                .diagnostic_unique_receipts
                .get_mut(channel)
                .ok_or(TransportError::ReceiveFailed)?;
            *unique_receipts = unique_receipts.saturating_add(1);
            let delay = now_ms.wrapping_sub(receipt.first_receipt_time);
            if delay > t_seq {
                channel_diagnostics.n_missed = channel_diagnostics.n_missed.saturating_add(1);
            } else {
                let delay = u64::from(delay);
                channel_diagnostics.t_drift = channel_diagnostics.t_drift.saturating_add(delay);
                channel_diagnostics.t_drift2 = channel_diagnostics
                    .t_drift2
                    .saturating_add(delay.saturating_mul(delay));
            }
            *self
                .diagnostic_receipts
                .get_mut(index)
                .ok_or(TransportError::ReceiveFailed)? =
                (receipt.seen_channels != 0b11).then_some(receipt);
            return Ok(());
        }

        // Keep the boundary sequence-based. If the other channel already
        // presents a sequence belonging to the next window, close the current
        // window before accounting for that new sequence.
        if self.diagnostic_first_arrivals >= self.config.n_diagnose {
            self.complete_diagnostic_window()?;
        }

        let distance = sequence.wrapping_sub(self.seq_rx);
        if distance >= 0x8000_0000 {
            return Ok(());
        }

        self.diagnostic_first_arrivals = self.diagnostic_first_arrivals.saturating_add(1);
        let channel_diagnostics = self
            .channel_diagnostics
            .get_mut(channel)
            .ok_or(TransportError::ReceiveFailed)?;
        channel_diagnostics.received_packets =
            channel_diagnostics.received_packets.saturating_add(1);
        let unique_receipts = self
            .diagnostic_unique_receipts
            .get_mut(channel)
            .ok_or(TransportError::ReceiveFailed)?;
        *unique_receipts = unique_receipts.saturating_add(1);
        let receipt = DiagnosticReceipt {
            sequence,
            first_receipt_time: now_ms,
            seen_channels: channel_bit,
        };
        if let Some(slot) = self
            .diagnostic_receipts
            .iter_mut()
            .find(|slot| slot.is_none())
        {
            *slot = Some(receipt);
        } else {
            self.error_counters.diagnostic_overflows =
                self.error_counters.diagnostic_overflows.saturating_add(1);
        }
        Ok(())
    }

    fn complete_diagnostic_window(&mut self) -> Result<(), TransportError> {
        if !self.diagnostics_configuration_valid()
            || self.diagnostic_first_arrivals < self.config.n_diagnose
        {
            return Ok(());
        }

        for (channel, enabled) in self.enabled_channels().into_iter().enumerate() {
            if !enabled {
                continue;
            }
            let unique_receipts = *self
                .diagnostic_unique_receipts
                .get(channel)
                .ok_or(TransportError::ReceiveFailed)?;
            let missing = self
                .diagnostic_first_arrivals
                .saturating_sub(unique_receipts);
            let channel_diagnostics = self
                .channel_diagnostics
                .get_mut(channel)
                .ok_or(TransportError::ReceiveFailed)?;
            channel_diagnostics.n_missed = channel_diagnostics.n_missed.saturating_add(missing);
        }
        let report = RedundancyDiagnosticReport {
            n_diagnosis: self.config.n_diagnose,
            channel_ids: self.transport_channel_ids(),
            enabled_channels: self.enabled_channels(),
            channels: self.channel_diagnostics,
        };
        if self.completed_diagnostic_report.is_some() {
            self.error_counters.diagnostic_overflows =
                self.error_counters.diagnostic_overflows.saturating_add(1);
        } else {
            self.completed_diagnostic_report = Some(report);
        }
        self.diagnostic_receipts.fill(None);
        self.diagnostic_first_arrivals = 0;
        self.diagnostic_unique_receipts = [0; 2];
        self.channel_diagnostics = [RedundancyChannelDiagnostics::default(); 2];
        Ok(())
    }

    fn write_check_code(
        &self,
        frame: &mut [u8],
        check_start: usize,
        total_len: usize,
    ) -> Result<(), TransportError> {
        let data = frame
            .get(..check_start)
            .ok_or(TransportError::BufferTooSmall)?;
        match self.config.check_code {
            RedundancyCheckCode::None => Ok(()),
            RedundancyCheckCode::Crc32TypeB => {
                let check = crc32_type_b(data).to_le_bytes();
                frame
                    .get_mut(check_start..total_len)
                    .ok_or(TransportError::BufferTooSmall)?
                    .copy_from_slice(&check);
                Ok(())
            }
            RedundancyCheckCode::Crc32TypeC => {
                let check = crc32_type_c(data).to_le_bytes();
                frame
                    .get_mut(check_start..total_len)
                    .ok_or(TransportError::BufferTooSmall)?
                    .copy_from_slice(&check);
                Ok(())
            }
            RedundancyCheckCode::Crc16TypeD => {
                let check = crc16_type_d(data).to_le_bytes();
                frame
                    .get_mut(check_start..total_len)
                    .ok_or(TransportError::BufferTooSmall)?
                    .copy_from_slice(&check);
                Ok(())
            }
            RedundancyCheckCode::Crc16TypeE => {
                let check = crc16_type_e(data).to_le_bytes();
                frame
                    .get_mut(check_start..total_len)
                    .ok_or(TransportError::BufferTooSmall)?
                    .copy_from_slice(&check);
                Ok(())
            }
        }
    }

    fn check_code_matches(&self, frame: &[u8], total_len: usize) -> Result<bool, TransportError> {
        let check_len = self.config.check_code_len();
        let check_start = total_len
            .checked_sub(check_len)
            .ok_or(TransportError::BufferTooSmall)?;
        let data = frame
            .get(..check_start)
            .ok_or(TransportError::BufferTooSmall)?;
        let received = frame
            .get(check_start..total_len)
            .ok_or(TransportError::BufferTooSmall)?;
        Ok(match self.config.check_code {
            RedundancyCheckCode::None => true,
            RedundancyCheckCode::Crc32TypeB => received == crc32_type_b(data).to_le_bytes(),
            RedundancyCheckCode::Crc32TypeC => received == crc32_type_c(data).to_le_bytes(),
            RedundancyCheckCode::Crc16TypeD => received == crc16_type_d(data).to_le_bytes(),
            RedundancyCheckCode::Crc16TypeE => received == crc16_type_e(data).to_le_bytes(),
        })
    }
}

fn crc32_type_b(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for byte in data {
        crc ^= u32::from(*byte) << 24;
        for _ in 0..8 {
            crc = if (crc & 0x8000_0000) != 0 {
                (crc << 1) ^ 0xEE5B_42FD
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn crc32_type_c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn crc16_type_d(data: &[u8]) -> u16 {
    reflected_crc16(data, 0x8408)
}

fn crc16_type_e(data: &[u8]) -> u16 {
    reflected_crc16(data, 0xA001)
}

fn reflected_crc16(data: &[u8], polynomial: u16) -> u16 {
    let mut crc = 0u16;
    for byte in data {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ polynomial
            } else {
                crc >> 1
            };
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::{
        ChannelSendStatus, RedundancyLayer, RedundancySendError, RedundancyState, crc16_type_d,
        crc16_type_e, crc32_type_b, crc32_type_c,
    };
    use crate::core::config::{RedundancyCheckCode, RedundancyConfig};
    use rasta_platform::{ChannelId, Transport, TransportError};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    type FrameQueue = Rc<RefCell<VecDeque<Vec<u8>>>>;
    type QueueLayer = RedundancyLayer<QueueTransport, QueueTransport>;

    #[derive(Clone)]
    struct QueueTransport {
        incoming: FrameQueue,
        channel_id: ChannelId,
    }

    impl QueueTransport {
        fn new() -> (Self, FrameQueue) {
            let incoming = Rc::new(RefCell::new(VecDeque::new()));
            (
                Self {
                    incoming: incoming.clone(),
                    channel_id: ChannelId::UNSPECIFIED,
                },
                incoming,
            )
        }

        fn new_named(channel_id: ChannelId) -> (Self, FrameQueue) {
            let (mut transport, incoming) = Self::new();
            transport.channel_id = channel_id;
            (transport, incoming)
        }
    }

    impl Transport for QueueTransport {
        fn channel_id(&self) -> ChannelId {
            self.channel_id
        }

        fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
            Ok(())
        }

        fn receive(&mut self, output: &mut [u8]) -> Result<usize, TransportError> {
            let Some(frame) = self.incoming.borrow_mut().pop_front() else {
                return Ok(0);
            };
            output
                .get_mut(..frame.len())
                .ok_or(TransportError::BufferTooSmall)?
                .copy_from_slice(&frame);
            Ok(frame.len())
        }
    }

    #[derive(Clone)]
    struct CaptureTransport {
        sent: Rc<RefCell<Vec<Vec<u8>>>>,
    }

    impl Transport for CaptureTransport {
        fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
            self.sent.borrow_mut().push(data.to_vec());
            Ok(())
        }

        fn receive(&mut self, _output: &mut [u8]) -> Result<usize, TransportError> {
            Ok(0)
        }
    }

    #[derive(Clone)]
    struct FallibleCaptureTransport {
        sent: Rc<RefCell<Vec<Vec<u8>>>>,
        send_error: Option<TransportError>,
    }

    impl Transport for FallibleCaptureTransport {
        fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
            if let Some(error) = self.send_error {
                return Err(error);
            }
            self.sent.borrow_mut().push(data.to_vec());
            Ok(())
        }

        fn receive(&mut self, _output: &mut [u8]) -> Result<usize, TransportError> {
            Ok(0)
        }
    }

    struct ReceiveFailureTransport;

    impl Transport for ReceiveFailureTransport {
        fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
            Ok(())
        }

        fn receive(&mut self, _output: &mut [u8]) -> Result<usize, TransportError> {
            Err(TransportError::ReceiveFailed)
        }
    }

    #[derive(Clone)]
    struct DisabledTestTransport {
        channel_id: ChannelId,
        send_calls: Rc<RefCell<u32>>,
        receive_calls: Rc<RefCell<u32>>,
    }

    impl DisabledTestTransport {
        fn new(channel_id: ChannelId) -> (Self, Rc<RefCell<u32>>, Rc<RefCell<u32>>) {
            let send_calls = Rc::new(RefCell::new(0));
            let receive_calls = Rc::new(RefCell::new(0));
            (
                Self {
                    channel_id,
                    send_calls: send_calls.clone(),
                    receive_calls: receive_calls.clone(),
                },
                send_calls,
                receive_calls,
            )
        }
    }

    impl Transport for DisabledTestTransport {
        fn is_enabled(&self) -> bool {
            false
        }

        fn channel_id(&self) -> ChannelId {
            self.channel_id
        }

        fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
            *self.send_calls.borrow_mut() += 1;
            Err(TransportError::SendFailed)
        }

        fn receive(&mut self, _output: &mut [u8]) -> Result<usize, TransportError> {
            *self.receive_calls.borrow_mut() += 1;
            Err(TransportError::ReceiveFailed)
        }
    }

    fn frame(sequence: u32, payload: &[u8]) -> Vec<u8> {
        let length = RedundancyLayer::<QueueTransport, QueueTransport>::HEADER_SIZE
            .checked_add(payload.len())
            .expect("bounded test frame");
        let mut frame = vec![0u8; length];
        frame[0..2].copy_from_slice(
            &u16::try_from(length)
                .expect("test frame length fits u16")
                .to_le_bytes(),
        );
        frame[4..8].copy_from_slice(&sequence.to_le_bytes());
        frame[8..].copy_from_slice(payload);
        frame
    }

    fn frame_with_reserve(sequence: u32, reserve: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = frame(sequence, payload);
        frame[2..4].copy_from_slice(&reserve.to_le_bytes());
        frame
    }

    fn layer() -> (QueueLayer, FrameQueue) {
        let (transport_a, queue_a) = QueueTransport::new();
        let (transport_b, _) = QueueTransport::new();
        (
            RedundancyLayer::with_config(transport_a, transport_b, RedundancyConfig::default()),
            queue_a,
        )
    }

    #[test]
    fn invalid_diagnostic_channel_is_an_explicit_invariant_error() {
        let (mut layer, _) = layer();
        let diagnostics_before = layer.channel_diagnostics;
        let receipts_before = layer.diagnostic_unique_receipts;

        assert_eq!(
            layer.observe_valid_frame(0, 2, 0, 100),
            Err(TransportError::ReceiveFailed)
        );
        assert_eq!(layer.channel_diagnostics, diagnostics_before);
        assert_eq!(layer.diagnostic_unique_receipts, receipts_before);
    }

    fn two_channel_layer() -> (QueueLayer, FrameQueue, FrameQueue) {
        let (transport_a, queue_a) = QueueTransport::new();
        let (transport_b, queue_b) = QueueTransport::new();
        (
            RedundancyLayer::with_config(
                transport_a,
                transport_b,
                RedundancyConfig {
                    n_diagnose: 2,
                    ..RedundancyConfig::default()
                },
            ),
            queue_a,
            queue_b,
        )
    }

    fn checked_frame(check_code: RedundancyCheckCode, sequence: u32, payload: &[u8]) -> Vec<u8> {
        checked_frame_with_reserve(check_code, sequence, 0, payload)
    }

    fn checked_frame_with_reserve(
        check_code: RedundancyCheckCode,
        sequence: u32,
        reserve: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let config = RedundancyConfig {
            check_code,
            ..RedundancyConfig::default()
        };
        let payload_end = RedundancyLayer::<QueueTransport, QueueTransport>::HEADER_SIZE
            .checked_add(payload.len())
            .expect("bounded test frame");
        let total_len = payload_end
            .checked_add(config.check_code_len())
            .expect("bounded test frame");
        let mut frame = vec![0u8; total_len];
        frame[0..2].copy_from_slice(
            &u16::try_from(total_len)
                .expect("test frame length fits u16")
                .to_le_bytes(),
        );
        frame[2..4].copy_from_slice(&reserve.to_le_bytes());
        frame[4..8].copy_from_slice(&sequence.to_le_bytes());
        frame[8..payload_end].copy_from_slice(payload);
        let check = match check_code {
            RedundancyCheckCode::None => Vec::new(),
            RedundancyCheckCode::Crc32TypeB => {
                crc32_type_b(&frame[..payload_end]).to_le_bytes().to_vec()
            }
            RedundancyCheckCode::Crc32TypeC => {
                crc32_type_c(&frame[..payload_end]).to_le_bytes().to_vec()
            }
            RedundancyCheckCode::Crc16TypeD => {
                crc16_type_d(&frame[..payload_end]).to_le_bytes().to_vec()
            }
            RedundancyCheckCode::Crc16TypeE => {
                crc16_type_e(&frame[..payload_end]).to_le_bytes().to_vec()
            }
        };
        frame[payload_end..].copy_from_slice(&check);
        frame
    }

    fn layer_with_check(check_code: RedundancyCheckCode) -> (QueueLayer, FrameQueue) {
        let (transport_a, queue_a) = QueueTransport::new();
        let (transport_b, _) = QueueTransport::new();
        (
            RedundancyLayer::with_config(
                transport_a,
                transport_b,
                RedundancyConfig {
                    check_code,
                    ..RedundancyConfig::default()
                },
            ),
            queue_a,
        )
    }

    fn sent_wire_frame(check_code: RedundancyCheckCode) -> Vec<u8> {
        let sent_a = Rc::new(RefCell::new(Vec::new()));
        let sent_b = Rc::new(RefCell::new(Vec::new()));
        let mut layer = RedundancyLayer::with_config(
            CaptureTransport {
                sent: sent_a.clone(),
            },
            CaptureTransport {
                sent: sent_b.clone(),
            },
            RedundancyConfig {
                check_code,
                ..RedundancyConfig::default()
            },
        );
        layer.send(b"abc").unwrap();
        assert_eq!(*sent_a.borrow(), *sent_b.borrow());
        sent_a.borrow()[0].clone()
    }

    #[test]
    fn configured_crc_algorithms_match_din_known_vectors() {
        let input = b"123456789";
        assert_eq!(crc32_type_b(input), 0x0E7C_650A);
        assert_eq!(crc32_type_c(input), 0xE306_9283);
        assert_eq!(crc16_type_d(input), 0x2189);
        assert_eq!(crc16_type_e(input), 0xBB3D);
    }

    #[test]
    fn configured_crc_variants_have_byte_exact_wire_frames() {
        assert_eq!(
            sent_wire_frame(RedundancyCheckCode::Crc32TypeB),
            [
                0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x62, 0x63, 0x43, 0xd7, 0x9d,
                0x37,
            ]
        );
        assert_eq!(
            sent_wire_frame(RedundancyCheckCode::Crc32TypeC),
            [
                0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x62, 0x63, 0xad, 0x13, 0xa1,
                0xba,
            ]
        );
        assert_eq!(
            sent_wire_frame(RedundancyCheckCode::Crc16TypeD),
            [
                0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x62, 0x63, 0x87, 0xef,
            ]
        );
        assert_eq!(
            sent_wire_frame(RedundancyCheckCode::Crc16TypeE),
            [
                0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x62, 0x63, 0x03, 0x3b,
            ]
        );
    }

    #[test]
    fn sender_initialises_reserve_to_zero_on_every_channel() {
        for check_code in [
            RedundancyCheckCode::None,
            RedundancyCheckCode::Crc32TypeB,
            RedundancyCheckCode::Crc32TypeC,
            RedundancyCheckCode::Crc16TypeD,
            RedundancyCheckCode::Crc16TypeE,
        ] {
            let frame = sent_wire_frame(check_code);
            assert_eq!(&frame[2..4], [0, 0]);
        }
    }

    #[test]
    fn partial_send_reports_the_failed_channel_and_consumes_sequence() {
        let sent_a = Rc::new(RefCell::new(Vec::new()));
        let sent_b = Rc::new(RefCell::new(Vec::new()));
        let mut layer = RedundancyLayer::with_config(
            FallibleCaptureTransport {
                sent: sent_a.clone(),
                send_error: None,
            },
            FallibleCaptureTransport {
                sent: sent_b.clone(),
                send_error: Some(TransportError::SendFailed),
            },
            RedundancyConfig {
                n_diagnose: 1,
                ..RedundancyConfig::default()
            },
        );

        let outcome = layer.send_with_outcome(b"first").unwrap();
        assert_eq!(outcome.channel_a, ChannelSendStatus::Sent);
        assert_eq!(
            outcome.channel_b,
            ChannelSendStatus::Failed(TransportError::SendFailed)
        );
        assert_eq!(layer.last_send_outcome(), Some(outcome));
        assert_eq!(layer.error_counters.transport_send_failures, [0, 1]);
        assert_eq!(layer.tx_seq, 1);
        assert_eq!(sent_a.borrow().len(), 1);
        assert!(sent_b.borrow().is_empty());
        assert_eq!(
            u32::from_le_bytes(sent_a.borrow()[0][4..8].try_into().unwrap()),
            0
        );

        let second = layer.send_with_outcome(b"second").unwrap();
        assert_eq!(second.channel_a, ChannelSendStatus::Sent);
        assert_eq!(layer.tx_seq, 2);
        assert_eq!(layer.error_counters.transport_send_failures, [0, 2]);
        let frames = sent_a.borrow();
        assert_eq!(u32::from_le_bytes(frames[0][4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(frames[1][4..8].try_into().unwrap()), 1);
    }

    #[test]
    fn one_channel_profile_skips_disabled_slot_for_send_receive_and_diagnostics() {
        let id_a = ChannelId::new(1).unwrap();
        let id_b = ChannelId::new(2).unwrap();
        let (transport_a, queue_a) = QueueTransport::new_named(id_a);
        let (transport_b, send_calls, receive_calls) = DisabledTestTransport::new(id_b);
        let mut layer = RedundancyLayer::with_config(
            transport_a,
            transport_b,
            RedundancyConfig {
                n_diagnose: 1,
                ..RedundancyConfig::default()
            },
        );
        assert!(layer.transport_configuration_valid());
        assert_eq!(layer.enabled_channels(), [true, false]);

        let outcome = layer.send_with_outcome(b"one-channel").unwrap();
        assert_eq!(outcome.channel_a, ChannelSendStatus::Sent);
        assert_eq!(outcome.channel_b, ChannelSendStatus::Disabled);
        assert_eq!(layer.error_counters.transport_send_failures, [0, 0]);
        assert_eq!(*send_calls.borrow(), 0);

        queue_a.borrow_mut().push_back(frame(0, b"received"));
        let mut output = [0u8; 32];
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"received");
        assert_eq!(*receive_calls.borrow(), 0);
        let report = layer.take_diagnostic_report().unwrap();
        assert_eq!(report.channel_ids, [id_a, id_b]);
        assert_eq!(report.enabled_channels, [true, false]);
        assert_eq!(report.channels[0].n_missed, 0);
        assert_eq!(
            report.channels[1],
            super::RedundancyChannelDiagnostics::default()
        );
    }

    #[test]
    fn zero_enabled_channels_is_an_explicit_invalid_configuration() {
        let (transport_a, send_a, receive_a) =
            DisabledTestTransport::new(ChannelId::new(1).unwrap());
        let (transport_b, send_b, receive_b) =
            DisabledTestTransport::new(ChannelId::new(2).unwrap());
        let mut layer = RedundancyLayer::with_config(
            transport_a,
            transport_b,
            RedundancyConfig {
                n_diagnose: 1,
                ..RedundancyConfig::default()
            },
        );
        assert!(!layer.transport_configuration_valid());
        assert_eq!(layer.enabled_channels(), [false, false]);
        assert_eq!(layer.error_counters.invalid_configurations, 1);
        assert_eq!(
            layer.send_with_outcome(b"impossible"),
            Err(RedundancySendError::NoEnabledChannel)
        );
        assert_eq!(
            layer.last_send_outcome(),
            Some(super::RedundancySendOutcome {
                channel_a: ChannelSendStatus::Disabled,
                channel_b: ChannelSendStatus::Disabled,
            })
        );
        assert_eq!(
            layer.receive_at(&mut [0u8; 8], 0, 100),
            Err(TransportError::ReceiveFailed)
        );
        assert_eq!((*send_a.borrow(), *send_b.borrow()), (0, 0));
        assert_eq!((*receive_a.borrow(), *receive_b.borrow()), (0, 0));
    }

    #[test]
    fn total_send_failure_reports_both_channels_and_does_not_consume_sequence() {
        let failed_a = Rc::new(RefCell::new(Vec::new()));
        let failed_b = Rc::new(RefCell::new(Vec::new()));
        let mut layer = RedundancyLayer::with_config(
            FallibleCaptureTransport {
                sent: failed_a,
                send_error: Some(TransportError::ReceiveFailed),
            },
            FallibleCaptureTransport {
                sent: failed_b,
                send_error: Some(TransportError::SendFailed),
            },
            RedundancyConfig {
                n_diagnose: 1,
                ..RedundancyConfig::default()
            },
        );

        let error = layer.send_with_outcome(b"not-sent").unwrap_err();
        let RedundancySendError::NoChannelSucceeded(outcome) = error else {
            panic!("expected an explicit per-channel failure outcome");
        };
        assert_eq!(
            outcome.channel_a,
            ChannelSendStatus::Failed(TransportError::ReceiveFailed)
        );
        assert_eq!(
            outcome.channel_b,
            ChannelSendStatus::Failed(TransportError::SendFailed)
        );
        assert_eq!(layer.last_send_outcome(), Some(outcome));
        assert_eq!(layer.error_counters.transport_send_failures, [1, 1]);
        assert_eq!(layer.tx_seq, 0);

        layer.transport_a.send_error = None;
        layer.transport_b.send_error = None;
        layer.send(b"retry").unwrap();
        let frame_a = &layer.transport_a.sent.borrow()[0];
        let frame_b = &layer.transport_b.sent.borrow()[0];
        assert_eq!(u32::from_le_bytes(frame_a[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(frame_b[4..8].try_into().unwrap()), 0);
        assert_eq!(layer.tx_seq, 1);
        assert_eq!(layer.error_counters.transport_send_failures, [1, 1]);
    }

    #[test]
    fn successful_wire_send_has_no_fallible_post_send_bookkeeping() {
        let sent_a = Rc::new(RefCell::new(Vec::new()));
        let sent_b = Rc::new(RefCell::new(Vec::new()));
        let mut layer = RedundancyLayer::with_config(
            FallibleCaptureTransport {
                sent: sent_a.clone(),
                send_error: None,
            },
            FallibleCaptureTransport {
                sent: sent_b.clone(),
                send_error: Some(TransportError::SendFailed),
            },
            RedundancyConfig::default(),
        );
        layer.error_counters.transport_send_failures = [u32::MAX, u32::MAX];

        let outcome = layer.send_with_outcome(b"on-wire").unwrap();

        assert_eq!(outcome.channel_a, ChannelSendStatus::Sent);
        assert_eq!(
            outcome.channel_b,
            ChannelSendStatus::Failed(TransportError::SendFailed)
        );
        assert_eq!(layer.last_send_outcome(), Some(outcome));
        assert_eq!(layer.error_counters.transport_send_failures, [u32::MAX; 2]);
        assert_eq!(layer.tx_seq, 1);
        assert_eq!(sent_a.borrow().len(), 1);
        assert!(sent_b.borrow().is_empty());
        assert_eq!(
            u32::from_le_bytes(sent_a.borrow()[0][4..8].try_into().unwrap()),
            0
        );
    }

    #[test]
    fn figure_14_open_close_lifecycle_ignores_data_while_closed_and_reinitialises() {
        let (mut layer, queue) = layer();
        layer.send(b"consume-sequence-zero").unwrap();
        assert_eq!(layer.tx_seq, 1);
        queue.borrow_mut().push_back(frame(0, b"stale"));

        layer.close();
        assert_eq!(layer.state(), RedundancyState::Closed);
        let mut output = [0u8; 32];
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        assert_eq!(
            layer.send_with_outcome(b"closed").unwrap_err(),
            RedundancySendError::Closed
        );

        layer.open();
        assert_eq!(layer.state(), RedundancyState::Up);
        assert_eq!(layer.tx_seq, 0);
        assert_eq!(layer.seq_rx, 0);
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"stale");
        layer.send(b"new-session-zero").unwrap();
        assert_eq!(layer.tx_seq, 1);
        assert_eq!(
            layer.last_send_outcome().unwrap().channel_a,
            ChannelSendStatus::Sent
        );

        // Figure 14: `open` while Up does not run f_init and consume SeqTX.
        layer.open();
        assert_eq!(layer.tx_seq, 1);
        layer.send(b"same-session-one").unwrap();
        assert_eq!(layer.tx_seq, 2);
    }

    #[test]
    fn receive_data_from_one_channel_survives_other_channel_failure_with_diagnostics() {
        let (transport_a, queue_a) = QueueTransport::new();
        let mut layer = RedundancyLayer::with_config(
            transport_a,
            ReceiveFailureTransport,
            RedundancyConfig {
                n_diagnose: 2,
                ..RedundancyConfig::default()
            },
        );
        queue_a.borrow_mut().push_back(frame(0, b"available"));

        let mut output = [0u8; 32];
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"available");
        assert_eq!(layer.error_counters.transport_receive_failures, [0, 1]);

        assert_eq!(
            layer.receive_at(&mut output, 1, 100),
            Err(TransportError::ReceiveFailed)
        );
        assert_eq!(layer.error_counters.transport_receive_failures, [0, 2]);
    }

    #[test]
    fn duplicate_copy_is_suppressed_after_both_channels_are_polled() {
        let (mut layer, queue_a, queue_b) = two_channel_layer();
        queue_a.borrow_mut().push_back(frame(0, b"same"));
        queue_b.borrow_mut().push_back(frame(0, b"same"));

        let mut output = [0u8; 32];
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"same");
        assert_eq!(layer.error_counters.suppressed_channel_copies, 1);
        assert_eq!(layer.error_counters.sequence_rejections, 1);
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
    }

    #[test]
    fn polling_both_channels_never_overwrites_a_delivery_with_the_next_sequence() {
        let (mut layer, queue_a, queue_b) = two_channel_layer();
        queue_a.borrow_mut().push_back(frame(0, b"zero"));
        queue_b.borrow_mut().push_back(frame(1, b"one"));

        let mut output = [0u8; 32];
        let first = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..first], b"zero");
        assert_eq!(layer.pending_expected.unwrap().sequence, 1);

        let second = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..second], b"one");
        assert!(layer.pending_expected.is_none());
    }

    #[test]
    fn cleanup_discards_deferred_frames_before_the_next_open() {
        let (mut layer, queue) = layer();
        layer
            .send(b"make-nonzero-peer-sequence-admissible")
            .unwrap();
        queue.borrow_mut().push_back(frame(2, b"old-two"));
        let mut output = [0u8; 32];
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        assert!(layer.deferred.iter().any(Option::is_some));

        layer.close();
        assert!(layer.deferred.iter().all(Option::is_none));
        layer.open();
        queue.borrow_mut().push_back(frame(0, b"new-zero"));
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"new-zero");
        assert_eq!(layer.receive_at(&mut output, 101, 100).unwrap(), 0);
    }

    #[test]
    fn corrupt_crc_does_not_advance_outer_receive_sequence() {
        let (mut layer, queue) = layer_with_check(RedundancyCheckCode::Crc32TypeC);
        let mut corrupt = checked_frame(RedundancyCheckCode::Crc32TypeC, 0, b"valid");
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x80;
        queue.borrow_mut().push_back(corrupt);

        let mut output = [0u8; 32];
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        assert_eq!(layer.error_counters.checksum_failures, 1);

        queue
            .borrow_mut()
            .push_back(checked_frame(RedundancyCheckCode::Crc32TypeC, 0, b"valid"));
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"valid");
    }

    #[test]
    fn crc_covered_reserved_corruption_is_a_checksum_failure() {
        let (mut layer, queue) = layer_with_check(RedundancyCheckCode::Crc32TypeC);
        let mut corrupt = checked_frame(RedundancyCheckCode::Crc32TypeC, 0, b"payload");
        corrupt[2] ^= 0x01;
        queue.borrow_mut().push_back(corrupt);

        let mut output = [0u8; 32];
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        assert_eq!(layer.error_counters.checksum_failures, 1);
        assert_eq!(layer.error_counters.length_failures, 0);

        queue.borrow_mut().push_back(checked_frame(
            RedundancyCheckCode::Crc32TypeC,
            0,
            b"payload",
        ));
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"payload");
    }

    #[test]
    fn receiver_does_not_check_nonzero_reserve_without_a_check_code() {
        let (mut layer, queue) = layer();
        queue
            .borrow_mut()
            .push_back(frame_with_reserve(0, 0xA55A, b"payload"));

        let mut output = [0u8; 32];
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"payload");
        assert_eq!(layer.error_counters.length_failures, 0);
        assert_eq!(layer.error_counters.checksum_failures, 0);
    }

    #[test]
    fn receiver_does_not_check_crc_covered_nonzero_reserve_when_crc_is_valid() {
        let (mut layer, queue) = layer_with_check(RedundancyCheckCode::Crc32TypeC);
        queue.borrow_mut().push_back(checked_frame_with_reserve(
            RedundancyCheckCode::Crc32TypeC,
            0,
            0xA55A,
            b"payload",
        ));

        let mut output = [0u8; 32];
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"payload");
        assert_eq!(layer.error_counters.length_failures, 0);
        assert_eq!(layer.error_counters.checksum_failures, 0);
    }

    #[test]
    fn zero_length_outer_payload_does_not_advance_receive_sequence() {
        let (mut layer, queue) = layer();
        let mut output = [0u8; 32];
        queue.borrow_mut().push_back(frame(0, b""));
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        assert_eq!(layer.error_counters.length_failures, 1);

        queue.borrow_mut().push_back(frame(0, b"valid"));
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"valid");
    }

    #[test]
    fn figure_18_initial_guard_rejects_nonzero_until_local_or_remote_zero_progress() {
        let (mut layer, queue) = layer();
        let mut output = [0u8; 32];
        queue.borrow_mut().push_back(frame(1, b"premature"));
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        assert_eq!(layer.error_counters.sequence_rejections, 1);
        assert!(layer.deferred.iter().all(Option::is_none));

        layer.send(b"local-zero").unwrap();
        queue.borrow_mut().push_back(frame(1, b"now-deferred"));
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        assert!(
            layer
                .deferred
                .iter()
                .flatten()
                .any(|entry| entry.sequence == 1)
        );
    }

    #[test]
    fn immediate_expected_frame_survives_too_small_output() {
        let (mut layer, queue) = layer();
        queue.borrow_mut().push_back(frame(0, b"zero"));

        let error = layer.receive_at(&mut [0u8; 1], 0, 100).unwrap_err();
        assert_eq!(error, TransportError::BufferTooSmall);

        let mut output = [0u8; 32];
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"zero");
    }

    #[test]
    fn output_backpressure_does_not_prevent_diagnostic_window_completion() {
        let (transport_a, queue) = QueueTransport::new();
        let (transport_b, _) = QueueTransport::new();
        let mut layer = RedundancyLayer::with_config(
            transport_a,
            transport_b,
            RedundancyConfig {
                n_diagnose: 1,
                ..RedundancyConfig::default()
            },
        );
        queue.borrow_mut().push_back(frame(0, b"zero"));

        assert_eq!(
            layer.receive_at(&mut [0u8; 1], 0, 100),
            Err(TransportError::BufferTooSmall)
        );
        let report = layer.take_diagnostic_report().unwrap();
        assert_eq!(report.n_diagnosis, 1);
        assert_eq!(report.channels[0].received_packets, 1);

        let mut output = [0u8; 32];
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"zero");
    }

    #[test]
    fn deferred_expected_frame_survives_too_small_output() {
        let (mut layer, queue) = layer();
        let mut output = [0u8; 32];
        queue.borrow_mut().push_back(frame(0, b"zero"));
        assert_ne!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);

        queue.borrow_mut().push_back(frame(2, b"two"));
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        queue.borrow_mut().push_back(frame(1, b"one"));
        assert_ne!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);

        let error = layer.receive_at(&mut [0u8; 1], 0, 100).unwrap_err();
        assert_eq!(error, TransportError::BufferTooSmall);

        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"two");
    }

    #[test]
    fn second_channel_copy_within_t_seq_accumulates_drift() {
        let (mut layer, queue_a, queue_b) = two_channel_layer();
        let mut output = [0u8; 32];
        queue_a.borrow_mut().push_back(frame(0, b"zero"));
        assert_ne!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);

        queue_b.borrow_mut().push_back(frame(0, b"zero"));
        assert_eq!(layer.receive_at(&mut output, 50, 100).unwrap(), 0);

        assert_eq!(layer.channel_diagnostics[0].received_packets, 1);
        assert_eq!(layer.channel_diagnostics[1].received_packets, 1);
        assert_eq!(layer.channel_diagnostics[1].n_missed, 0);
        assert_eq!(layer.channel_diagnostics[1].t_drift, 50);
        assert_eq!(layer.channel_diagnostics[1].t_drift2, 2_500);
    }

    #[test]
    fn second_channel_copy_at_exactly_t_seq_is_not_missed() {
        let (mut layer, queue_a, queue_b) = two_channel_layer();
        let mut output = [0u8; 32];
        queue_a.borrow_mut().push_back(frame(0, b"zero"));
        assert_ne!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);

        queue_b.borrow_mut().push_back(frame(0, b"zero"));
        assert_eq!(layer.receive_at(&mut output, 100, 100).unwrap(), 0);

        assert_eq!(layer.channel_diagnostics[1].n_missed, 0);
        assert_eq!(layer.channel_diagnostics[1].t_drift, 100);
        assert_eq!(layer.channel_diagnostics[1].t_drift2, 10_000);
    }

    #[test]
    fn second_channel_copy_after_t_seq_is_counted_as_missed() {
        let (mut layer, queue_a, queue_b) = two_channel_layer();
        let mut output = [0u8; 32];
        queue_a.borrow_mut().push_back(frame(0, b"zero"));
        assert_ne!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);

        queue_b.borrow_mut().push_back(frame(0, b"zero"));
        assert_eq!(layer.receive_at(&mut output, 101, 100).unwrap(), 0);

        assert_eq!(layer.channel_diagnostics[1].n_missed, 1);
        assert_eq!(layer.channel_diagnostics[1].t_drift, 0);
        assert_eq!(layer.channel_diagnostics[1].t_drift2, 0);
    }

    #[test]
    fn per_channel_drift_uses_wrapping_time_and_the_actual_fastest_channel() {
        let (mut layer, queue_a, queue_b) = two_channel_layer();
        layer.seq_rx = u32::MAX;
        layer.tx_seq = 1;
        let mut output = [0u8; 32];
        queue_b.borrow_mut().push_back(frame(u32::MAX, b"max"));
        assert_ne!(layer.receive_at(&mut output, u32::MAX - 5, 100).unwrap(), 0);

        queue_a.borrow_mut().push_back(frame(u32::MAX, b"max"));
        assert_eq!(layer.receive_at(&mut output, 3, 100).unwrap(), 0);
        assert_eq!(layer.channel_diagnostics[0].t_drift, 9);
        assert_eq!(layer.channel_diagnostics[0].t_drift2, 81);
        assert_eq!(layer.channel_diagnostics[1].t_drift, 0);
    }

    #[test]
    fn missing_channel_copy_is_counted_when_diagnostic_window_completes() {
        let (transport_a, queue_a) = QueueTransport::new();
        let (transport_b, _) = QueueTransport::new();
        let mut layer = RedundancyLayer::with_config(
            transport_a,
            transport_b,
            RedundancyConfig {
                n_diagnose: 1,
                ..RedundancyConfig::default()
            },
        );
        let mut output = [0u8; 32];
        queue_a.borrow_mut().push_back(frame(0, b"zero"));
        assert_ne!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);

        let report = layer.take_diagnostic_report().unwrap();
        assert_eq!(report.n_diagnosis, 1);
        assert_eq!(report.channels[0].n_missed, 0);
        assert_eq!(report.channels[1].n_missed, 1);
        assert_eq!(
            layer.channel_diagnostics,
            [super::RedundancyChannelDiagnostics::default(); 2]
        );
    }

    #[test]
    fn n_diagnosis_is_a_distinct_sequence_count_not_elapsed_milliseconds() {
        let (mut layer, queue_a, queue_b) = two_channel_layer();
        let mut output = [0u8; 32];
        queue_a.borrow_mut().push_back(frame(0, b"zero"));
        queue_b.borrow_mut().push_back(frame(0, b"zero"));
        assert_ne!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);

        // Arbitrarily large elapsed time cannot close a two-sequence window.
        assert_eq!(layer.receive_at(&mut output, 1_000_000, 100).unwrap(), 0);
        assert_eq!(layer.take_diagnostic_report(), None);

        queue_a.borrow_mut().push_back(frame(1, b"one"));
        queue_b.borrow_mut().push_back(frame(1, b"one"));
        let length = layer.receive_at(&mut output, 1_000_001, 100).unwrap();
        assert_eq!(&output[..length], b"one");
        let report = layer.take_diagnostic_report().unwrap();
        assert_eq!(report.n_diagnosis, 2);
        assert_eq!(report.channels[0].received_packets, 2);
        assert_eq!(report.channels[1].received_packets, 2);
        assert_eq!(report.channels[0].n_missed, 0);
        assert_eq!(report.channels[1].n_missed, 0);
    }

    #[test]
    fn diagnostic_report_identifies_each_transport_channel() {
        let id_a = ChannelId::new(11).unwrap();
        let id_b = ChannelId::new(22).unwrap();
        let (transport_a, queue_a) = QueueTransport::new_named(id_a);
        let (transport_b, queue_b) = QueueTransport::new_named(id_b);
        let mut layer = RedundancyLayer::with_config(
            transport_a,
            transport_b,
            RedundancyConfig {
                n_diagnose: 1,
                ..RedundancyConfig::default()
            },
        );
        queue_a.borrow_mut().push_back(frame(0, b"zero"));
        queue_b.borrow_mut().push_back(frame(0, b"zero"));

        let mut output = [0u8; 32];
        assert_ne!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        let report = layer.take_diagnostic_report().unwrap();
        assert_eq!(report.channel_ids, [id_a, id_b]);
    }

    #[test]
    fn invalid_n_diagnosis_is_not_silently_clamped_to_one() {
        for invalid in [
            0,
            RedundancyLayer::<QueueTransport, QueueTransport>::MAX_N_DIAGNOSIS + 1,
        ] {
            let (transport_a, queue_a) = QueueTransport::new();
            let (transport_b, _) = QueueTransport::new();
            let mut layer = RedundancyLayer::with_config(
                transport_a,
                transport_b,
                RedundancyConfig {
                    n_diagnose: invalid,
                    ..RedundancyConfig::default()
                },
            );
            assert!(!layer.diagnostics_configuration_valid());
            assert_eq!(layer.error_counters.invalid_configurations, 1);

            queue_a.borrow_mut().push_back(frame(0, b"zero"));
            let mut output = [0u8; 32];
            assert_ne!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
            assert_eq!(layer.take_diagnostic_report(), None);
        }
    }

    #[test]
    fn outer_defer_timeout_expires_only_after_t_seq() {
        let (mut layer, queue) = layer();
        let mut output = [0u8; 32];
        queue.borrow_mut().push_back(frame(0, b"zero"));
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"zero");

        queue.borrow_mut().push_back(frame(2, b"two"));
        assert_eq!(layer.receive_at(&mut output, 10, 100).unwrap(), 0);
        assert_eq!(layer.receive_at(&mut output, 110, 100).unwrap(), 0);
        let length = layer.receive_at(&mut output, 111, 100).unwrap();
        assert_eq!(&output[..length], b"two");
    }

    #[test]
    fn expected_frame_available_at_timeout_is_processed_before_gap_skip() {
        let (mut layer, queue) = layer();
        let mut output = [0u8; 32];

        queue.borrow_mut().push_back(frame(0, b"zero"));
        let length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..length], b"zero");

        queue.borrow_mut().push_back(frame(2, b"two"));
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);

        queue.borrow_mut().push_back(frame(1, b"one"));
        let expected_length = layer.receive_at(&mut output, 101, 100).unwrap();
        assert_eq!(&output[..expected_length], b"one");

        let deferred_length = layer.receive_at(&mut output, 101, 100).unwrap();
        assert_eq!(&output[..deferred_length], b"two");
    }

    #[test]
    fn outer_duplicate_full_and_far_ahead_frames_are_rejected() {
        let (mut layer, queue) = layer();
        let mut output = [0u8; 32];
        queue.borrow_mut().push_back(frame(0, b"zero"));
        assert_ne!(layer.receive_at(&mut output, 0, 1_000).unwrap(), 0);

        for sequence in [2, 2, 3, 4, 5, 6, 100] {
            queue
                .borrow_mut()
                .push_back(frame(sequence, &[sequence as u8]));
            assert_eq!(layer.receive_at(&mut output, 1, 1_000).unwrap(), 0);
        }
        assert_eq!(layer.error_counters.sequence_rejections, 2);
        assert_eq!(layer.error_counters.defer_overflows, 1);
    }

    #[test]
    fn outer_sequence_classification_is_wraparound_safe() {
        let (mut layer, queue) = layer();
        layer.seq_rx = u32::MAX;
        let mut output = [0u8; 32];

        queue.borrow_mut().push_back(frame(0, b"wrapped"));
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        queue.borrow_mut().push_back(frame(u32::MAX, b"max"));
        let max_length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..max_length], b"max");
        let wrapped_length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..wrapped_length], b"wrapped");

        queue.borrow_mut().push_back(frame(1, b"one"));
        let one_length = layer.receive_at(&mut output, 0, 100).unwrap();
        assert_eq!(&output[..one_length], b"one");
    }

    #[test]
    fn figure_18_forward_distance_boundary_is_inclusive_and_wraparound_safe() {
        let (mut layer, queue) = layer();
        layer.seq_rx = u32::MAX - 10;
        layer.tx_seq = 1;
        let accepted = layer
            .seq_rx
            .wrapping_add(RedundancyLayer::<QueueTransport, QueueTransport>::MAX_FORWARD_DISTANCE);
        let rejected = accepted.wrapping_add(1);
        let mut output = [0u8; 32];

        queue.borrow_mut().push_back(frame(accepted, b"boundary"));
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        assert!(
            layer
                .deferred
                .iter()
                .flatten()
                .any(|entry| entry.sequence == accepted)
        );

        queue.borrow_mut().push_back(frame(rejected, b"too-far"));
        assert_eq!(layer.receive_at(&mut output, 0, 100).unwrap(), 0);
        assert_eq!(layer.error_counters.sequence_rejections, 1);
    }
}
