pub mod buffers;
pub mod config;
pub mod diagnostics;
pub mod disconnection;
pub mod error;
pub mod message_type;
pub mod packetization;
pub mod pdu;
pub mod redundancy;
pub mod retransmission;
pub mod safety_code;
pub mod sequence;
pub mod state_machine;

use crate::core::buffers::{AppRxQueue, BufferError};
use crate::core::config::RastaConfig;
use crate::core::diagnostics::{
    SrTimingDiagnosticReport, SrTimingDiagnostics, TimeoutTimingSample,
};
use crate::core::disconnection::{DisconnectionPayload, DisconnectionReason};
use crate::core::error::{ConnectionError, PacketError, TimeSupervisionError};
use crate::core::message_type::PacketType;
use crate::core::pdu::Packet;
pub use crate::core::redundancy::RedundancyLayer;
use crate::core::retransmission::RetransmissionBuffer;
use crate::core::safety_code::SafetyCodeConfig;
use crate::core::sequence::{SequenceHandler, SequenceResult};
use crate::core::state_machine::{
    RastaState, SrAction, SrEvent, SrRole, StateMachine, Table18Decision,
};
use rasta_platform::{Clock, Timer, Transport};

pub struct HeartbeatHandler<T: Timer> {
    pub timer: T,
    pub interval_ms: u32,
}

impl<T: Timer> HeartbeatHandler<T> {
    pub fn new(timer: T, interval_ms: u32) -> Self {
        Self { timer, interval_ms }
    }

    pub fn reset(&mut self) {
        self.timer.stop();
        self.timer.start(self.interval_ms);
    }

    pub fn stop(&mut self) {
        self.timer.stop();
    }

    pub fn is_due(&self) -> bool {
        self.timer.expired()
    }
}

pub struct TimeSupervisor {
    pub t_max_ms: u32,
    pub future_tolerance_ms: u32,
}

impl TimeSupervisor {
    pub const DEFAULT_FUTURE_TOLERANCE_MS: u32 = 100;

    pub fn new(t_max_ms: u32) -> Self {
        Self {
            t_max_ms,
            future_tolerance_ms: Self::DEFAULT_FUTURE_TOLERANCE_MS,
        }
    }

    pub fn validate(
        &self,
        local_now_ms: u32,
        remote_timestamp_ms: u32,
    ) -> Result<(), TimeSupervisionError> {
        let age = local_now_ms.wrapping_sub(remote_timestamp_ms);
        if age < 0x8000_0000 {
            if age > self.t_max_ms {
                return Err(TimeSupervisionError::TimestampTooOld);
            }
        } else {
            let future_offset = remote_timestamp_ms.wrapping_sub(local_now_ms);
            if future_offset > self.future_tolerance_ms {
                return Err(TimeSupervisionError::TimestampTooFarInFuture);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProtocolErrorCounters {
    /// DIN ECSafety: received PDU failed its safety-code check.
    pub ec_safety: u32,
    /// DIN ECAddress: sender or receiver identification was implausible.
    pub ec_address: u32,
    /// DIN ECType: the wire message type is undefined.
    pub ec_type: u32,
    /// DIN ECSN: sequence-number range/integrity check failed.
    pub ec_sn: u32,
    /// DIN ECCS: confirmed-sequence-number check failed.
    pub ec_cs: u32,
    /// Backward-compatible aggregate counters retained for existing callers.
    pub checksum_failures: u32,
    pub malformed_pdus: u32,
    pub sequence_failures: u32,
    pub timeout_disconnects: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProtocolEventCounters {
    pub sent_heartbeats: u32,
    pub received_heartbeats: u32,
    pub sent_data_pdus: u32,
    pub received_data_pdus: u32,
}

#[derive(Clone, Copy)]
struct SentRecord {
    sequence: u32,
    timestamp: u32,
    packet_type: PacketType,
}

#[derive(Clone, Copy)]
struct SentHistory {
    records: [Option<SentRecord>; 32],
}

impl SentHistory {
    fn new() -> Self {
        Self {
            records: [None; 32],
        }
    }

    fn available_slot(&self) -> Option<usize> {
        self.records.iter().position(Option::is_none)
    }

    fn count(&self) -> usize {
        self.records.iter().flatten().count()
    }

    fn record_at(
        &mut self,
        slot: usize,
        sequence: u32,
        timestamp: u32,
        packet_type: PacketType,
    ) -> Result<(), ConnectionError> {
        let destination = self
            .records
            .get_mut(slot)
            .ok_or(ConnectionError::BufferFull)?;
        if destination.is_some() {
            return Err(ConnectionError::BufferFull);
        }
        *destination = Some(SentRecord {
            sequence,
            timestamp,
            packet_type,
        });
        Ok(())
    }

    fn timestamp_for(&self, sequence: u32) -> Option<u32> {
        self.records
            .iter()
            .flatten()
            .find(|record| record.sequence == sequence)
            .map(|record| record.timestamp)
    }

    fn packet_type_for(&self, sequence: u32) -> Option<PacketType> {
        self.records
            .iter()
            .flatten()
            .find(|record| record.sequence == sequence)
            .map(|record| record.packet_type)
    }

    fn record_for_type(&self, packet_type: PacketType) -> Option<SentRecord> {
        self.records
            .iter()
            .flatten()
            .find(|record| record.packet_type == packet_type)
            .copied()
    }

    fn clear_up_to(&mut self, confirmed_sequence: u32) -> usize {
        let mut released = 0usize;
        for record in &mut self.records {
            if record
                .as_ref()
                .is_some_and(|entry| confirmed_sequence.wrapping_sub(entry.sequence) < 0x8000_0000)
            {
                *record = None;
                released = released.saturating_add(1);
            }
        }
        released
    }

    fn clear(&mut self) {
        self.records.fill(None);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfirmedTimestampError {
    Sequence,
    Timeout,
}

pub struct RastaConnection<T1: Transport, T2: Transport, TimerCtx: Timer, C: Clock> {
    pub state_machine: StateMachine,
    pub redundancy: RedundancyLayer<T1, T2>,
    pub clock: C,
    pub heartbeat: HeartbeatHandler<TimerCtx>,
    pub sequence: SequenceHandler,
    pub retransmission: RetransmissionBuffer,
    pub sender_id: u32,
    pub remote_id: u32,
    pub safety_code: SafetyCodeConfig,
    pub t_max: u32,
    pub t_seq: u32,
    /// Locally advertised receive window. It is clamped to fixed storage.
    pub n_send_max: u16,
    pub error_counters: ProtocolErrorCounters,
    pub event_counters: ProtocolEventCounters,
    pub last_disconnection_received: Option<DisconnectionPayload>,
    remote_n_send_max: u16,
    initial_csr: u32,
    csr: u32,
    csr_timestamp: u32,
    /// CTSR: latest accepted confirmed timestamp in this endpoint's clock.
    ctsr: u32,
    last_received_timestamp: u32,
    incoming_timer_started_at: u32,
    incoming_timer_duration: u32,
    incoming_timer_running: bool,
    sent_history: SentHistory,
    send_allowance_remaining: u16,
    retransmission_request_pending: bool,
    application_data_pending: bool,
    messages_without_acknowledgement: Option<u16>,
    incoming_without_acknowledgement: u16,
    mwa_confirmation_due: bool,
    outgoing_confirmation_epoch: u32,
    sr_timing_diagnostics: Option<SrTimingDiagnostics>,
    rx_buffer: [u8; 512],
    tx_buffer: [u8; 512],
    app_rx: AppRxQueue,
}

impl<T1: Transport, T2: Transport, TimerCtx: Timer, C: Clock> RastaConnection<T1, T2, TimerCtx, C> {
    pub(crate) fn new(
        transport_a: T1,
        transport_b: T2,
        timer: TimerCtx,
        clock: C,
        config: RastaConfig,
    ) -> Self {
        let initial_csr = config.initial_seq.wrapping_sub(1);
        let mut redundancy =
            RedundancyLayer::with_config(transport_a, transport_b, config.redundancy);
        // Figure 5: an SR connection constructed in Closed owns a closed
        // redundant channel. OpenConnection starts a fresh outer session.
        redundancy.close();
        Self {
            state_machine: StateMachine::new(),
            redundancy,
            clock,
            heartbeat: HeartbeatHandler::new(timer, config.heartbeat_interval_ms),
            sequence: SequenceHandler::with_initial_tx(config.initial_seq),
            retransmission: RetransmissionBuffer::new(),
            sender_id: config.sender_id,
            remote_id: config.remote_id,
            safety_code: config.safety_code,
            t_max: config.t_max,
            t_seq: config.t_seq,
            n_send_max: config.n_send_max,
            error_counters: ProtocolErrorCounters::default(),
            event_counters: ProtocolEventCounters::default(),
            last_disconnection_received: None,
            remote_n_send_max: RetransmissionBuffer::CAPACITY as u16,
            initial_csr,
            csr: initial_csr,
            csr_timestamp: 0,
            ctsr: 0,
            last_received_timestamp: 0,
            incoming_timer_started_at: 0,
            incoming_timer_duration: 0,
            incoming_timer_running: false,
            sent_history: SentHistory::new(),
            send_allowance_remaining: RetransmissionBuffer::CAPACITY as u16,
            retransmission_request_pending: false,
            application_data_pending: false,
            messages_without_acknowledgement: None,
            incoming_without_acknowledgement: 0,
            mwa_confirmation_due: false,
            outgoing_confirmation_epoch: 0,
            sr_timing_diagnostics: None,
            rx_buffer: [0; 512],
            tx_buffer: [0; 512],
            app_rx: AppRxQueue::new(),
        }
    }

    fn role(&self) -> SrRole {
        if self.sender_id > self.remote_id {
            SrRole::Server
        } else {
            SrRole::Client
        }
    }

    fn apply_table_18_decision(
        &mut self,
        decision: Table18Decision,
    ) -> Result<(), ConnectionError> {
        if decision.action == SrAction::SendDisconnection || decision.reason.is_some() {
            return Err(ConnectionError::StateTransitionInvalid);
        }
        let previous_state = self.state_machine.current_state;
        self.state_machine.apply(decision);
        if previous_state == RastaState::Start && decision.next_state == RastaState::Up {
            self.error_counters = ProtocolErrorCounters::default();
        }
        if decision.next_state == RastaState::Up
            && let Some(diagnostics) = self.sr_timing_diagnostics.as_mut()
        {
            diagnostics.start_connection();
        }
        if previous_state != decision.next_state {
            if self.heartbeat_is_enabled_in(decision.next_state) {
                self.heartbeat.reset();
            } else {
                self.heartbeat.stop();
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn force_state_for_test(&mut self, new_state: RastaState) {
        self.state_machine.current_state = new_state;
        if self.heartbeat_is_enabled_in(new_state) {
            self.heartbeat.reset();
        } else {
            self.heartbeat.stop();
        }
    }

    fn heartbeat_is_enabled_in(&self, state: RastaState) -> bool {
        matches!(
            state,
            RastaState::Up
                | RastaState::RetransmissionRequested
                | RastaState::RetransmissionRunning
        ) || (state == RastaState::Start && self.sender_id > self.remote_id)
    }

    /// Applies the Table 18 SendData service cell before an application
    /// message is adopted. `false` means that the service was ignored or its
    /// category-1 cleanup completed without adopting data.
    pub(crate) fn application_data_may_be_adopted(&mut self) -> Result<bool, ConnectionError> {
        let decision = StateMachine::decide(
            self.state_machine.current_state,
            self.role(),
            SrEvent::SendData,
        );
        match decision.action {
            SrAction::SendData => Ok(true),
            SrAction::Ignore => Ok(false),
            SrAction::CloseWithoutMessage => {
                self.enter_closed();
                Ok(false)
            }
            SrAction::SendDisconnection => {
                self.fail_with_disconnect(
                    decision.reason.ok_or(ConnectionError::ProtocolViolation)?,
                    ConnectionError::StateTransitionInvalid,
                )?;
                Ok(false)
            }
            _ => Err(ConnectionError::StateTransitionInvalid),
        }
    }

    /// CTSPDU captured when the application adopts the oldest message of a
    /// packetized batch.
    pub(crate) const fn application_data_confirmed_timestamp(&self) -> u32 {
        self.last_received_timestamp
    }

    /// Keeps the core timer path aware of data retained by the application
    /// facade. A due Th must never overtake that data with a Heartbeat.
    pub(crate) fn set_application_data_pending(&mut self, pending: bool) {
        self.application_data_pending = pending;
    }

    /// Installs the already validated Table 23 MWA value for the strict
    /// application facade. Direct crate-internal protocol fixtures that do not
    /// use project configuration leave this optional behavior disabled.
    pub(crate) fn configure_messages_without_acknowledgement(&mut self, mwa: u16) {
        self.messages_without_acknowledgement = Some(mwa);
        self.incoming_without_acknowledgement = 0;
        self.mwa_confirmation_due = false;
    }

    /// Installs the validated, fixed-memory SR channel-quality accumulator
    /// owned by this protocol connection.
    pub(crate) fn configure_sr_timing_diagnostics(&mut self, diagnostics: SrTimingDiagnostics) {
        self.sr_timing_diagnostics = Some(diagnostics);
    }

    /// Whether an SR timing report is waiting in the core queue.
    pub(crate) fn has_sr_timing_report(&self) -> bool {
        self.sr_timing_diagnostics
            .as_ref()
            .is_some_and(SrTimingDiagnostics::has_report)
    }

    /// Removes the oldest SR timing report after the caller has reserved
    /// enough space to publish it.
    pub(crate) fn take_sr_timing_report(&mut self) -> Option<SrTimingDiagnosticReport> {
        self.sr_timing_diagnostics
            .as_mut()
            .and_then(SrTimingDiagnostics::take_report)
    }

    /// Number of reports dropped at the fixed SR diagnostic report boundary.
    pub(crate) fn sr_timing_report_overflows(&self) -> u32 {
        self.sr_timing_diagnostics
            .as_ref()
            .map_or(0, SrTimingDiagnostics::report_overflows)
    }

    #[cfg(test)]
    pub(crate) fn sr_timing_observed_samples_for_test(&self) -> u32 {
        self.sr_timing_diagnostics
            .as_ref()
            .map_or(0, SrTimingDiagnostics::observed_samples)
    }

    /// Remaining successfully sendable, confirmation-bearing SR PDUs under
    /// the current peer `Nsendmax` allowance.
    pub(crate) const fn peer_send_allowance_remaining(&self) -> u16 {
        self.send_allowance_remaining
    }

    /// Whether exactly MWA regularly accepted incoming PDUs await an outgoing
    /// confirmation.
    pub(crate) const fn mwa_confirmation_due(&self) -> bool {
        self.mwa_confirmation_due
    }

    /// Sends the additional MWA Heartbeat. A failed send leaves the due flag
    /// untouched so the caller can retry after processing a peer confirmation.
    pub(crate) fn send_mwa_confirmation(&mut self) -> Result<(), ConnectionError> {
        if !self.mwa_confirmation_due {
            return Ok(());
        }
        self.send_prepared_packet(PacketType::Heartbeat, &[])
    }

    #[cfg(test)]
    pub(crate) const fn incoming_without_acknowledgement_for_test(&self) -> u16 {
        self.incoming_without_acknowledgement
    }

    /// Reports whether a pending application batch must be sent instead of a
    /// heartbeat at the current Th boundary.
    pub(crate) fn pending_data_precedes_heartbeat(&self) -> bool {
        if !self.application_data_pending || !self.heartbeat.is_due() {
            return false;
        }
        StateMachine::decide(
            self.state_machine.current_state,
            self.role(),
            SrEvent::HeartbeatTimeout,
        )
        .action
            == SrAction::SendHeartbeat
    }

    fn record_successful_outgoing_confirmation(&mut self, packet_type: PacketType) {
        if packet_type == PacketType::ConnectionRequest {
            return;
        }
        self.incoming_without_acknowledgement = 0;
        self.mwa_confirmation_due = false;
        self.outgoing_confirmation_epoch = self.outgoing_confirmation_epoch.wrapping_add(1);
    }

    fn record_regularly_accepted_incoming(&mut self, outgoing_epoch_before: u32) {
        let Some(mwa) = self.messages_without_acknowledgement else {
            return;
        };
        // A response emitted while adopting this PDU already confirmed it.
        if self.outgoing_confirmation_epoch != outgoing_epoch_before {
            return;
        }
        self.incoming_without_acknowledgement = self
            .incoming_without_acknowledgement
            .saturating_add(1)
            .min(mwa);
        if self.incoming_without_acknowledgement == mwa {
            self.mwa_confirmation_due = true;
        }
    }

    pub fn connect(&mut self) -> Result<(), ConnectionError> {
        if self.sender_id == self.remote_id {
            return Err(ConnectionError::ProtocolViolation);
        }
        let decision = StateMachine::decide(
            self.state_machine.current_state,
            self.role(),
            SrEvent::OpenConnection,
        );
        match decision.action {
            SrAction::InitializeServer => {
                self.reset_session();
                self.apply_table_18_decision(decision)
            }
            SrAction::SendConnectionRequest => {
                self.reset_session();
                let payload = self.connection_payload()?;
                self.send_prepared_packet(PacketType::ConnectionRequest, &payload)?;
                let now = self.clock.now_ms();
                self.start_incoming_timer(now, self.t_max);
                self.ctsr = now;
                self.apply_table_18_decision(decision)
            }
            SrAction::CloseWithoutMessage => {
                self.enter_closed();
                Ok(())
            }
            SrAction::SendDisconnection => self.fail_with_disconnect(
                decision.reason.ok_or(ConnectionError::ProtocolViolation)?,
                ConnectionError::StateTransitionInvalid,
            ),
            _ => Err(ConnectionError::StateTransitionInvalid),
        }
    }

    pub fn disconnect(&mut self) -> Result<(), ConnectionError> {
        self.disconnect_with_detailed_reason(0)
    }

    pub fn disconnect_with_detailed_reason(
        &mut self,
        detailed_reason: u16,
    ) -> Result<(), ConnectionError> {
        if matches!(
            self.state_machine.current_state,
            RastaState::Closed | RastaState::Down
        ) {
            self.enter_closed();
            return Ok(());
        }

        let send_result =
            self.send_disconnect_pdu(DisconnectionReason::UserRequest, detailed_reason);
        self.enter_closed();
        send_result
    }

    pub fn disconnect_with_error(&mut self) -> Result<(), ConnectionError> {
        self.fail_with_disconnect(
            DisconnectionReason::ProtocolSequenceError,
            ConnectionError::ProtocolViolation,
        )
    }

    pub fn process(&mut self) -> Result<(), ConnectionError> {
        let local_now = self.clock.now_ms();
        if self.is_active() && self.incoming_timer_expired(local_now) {
            self.error_counters.timeout_disconnects =
                self.error_counters.timeout_disconnects.saturating_add(1);
            let decision = StateMachine::decide(
                self.state_machine.current_state,
                self.role(),
                SrEvent::IncomingTimeout,
            );
            return self.fail_with_disconnect(
                decision.reason.ok_or(ConnectionError::ProtocolViolation)?,
                ConnectionError::SafetyTimeout,
            );
        }

        if self.retransmission_request_pending {
            self.request_retransmission()?;
        }

        if self.heartbeat.is_due() && !self.application_data_pending {
            let decision = StateMachine::decide(
                self.state_machine.current_state,
                self.role(),
                SrEvent::HeartbeatTimeout,
            );
            if decision.action == SrAction::SendHeartbeat {
                match self.send_prepared_packet(PacketType::Heartbeat, &[]) {
                    Ok(()) => {}
                    Err(ConnectionError::BufferFull) => {
                        // The peer has not confirmed enough outstanding PDUs
                        // to retain another CTSPDU safely.  Retry on Th while
                        // Ti continues to supervise the connection.
                        self.heartbeat.reset();
                    }
                    Err(error) => return Err(error),
                }
            } else if decision.action == SrAction::Ignore {
                self.heartbeat.stop();
            } else {
                return Err(ConnectionError::StateTransitionInvalid);
            }
        }

        let bytes_read =
            match self
                .redundancy
                .receive_at(&mut self.rx_buffer, local_now, self.t_seq)
            {
                Ok(bytes) => bytes,
                Err(error) => return Err(ConnectionError::Transport(error)),
            };
        if bytes_read == 0 {
            return Ok(());
        }

        let rx_slice = self
            .rx_buffer
            .get(..bytes_read)
            .ok_or(ConnectionError::BufferFull)?;
        let packet = match Packet::parse_for_protocol(
            rx_slice,
            &self.safety_code,
            self.sender_id,
            self.remote_id,
        ) {
            Ok(packet) => packet,
            Err(PacketError::ChecksumMismatch) => {
                self.error_counters.ec_safety = self.error_counters.ec_safety.saturating_add(1);
                self.error_counters.checksum_failures =
                    self.error_counters.checksum_failures.saturating_add(1);
                return Ok(());
            }
            Err(PacketError::InvalidType) => {
                self.error_counters.ec_type = self.error_counters.ec_type.saturating_add(1);
                self.error_counters.malformed_pdus =
                    self.error_counters.malformed_pdus.saturating_add(1);
                return Ok(());
            }
            Err(PacketError::InvalidAddress) => {
                self.error_counters.ec_address = self.error_counters.ec_address.saturating_add(1);
                return Ok(());
            }
            Err(PacketError::UnsupportedProtocolVersion) => {
                self.error_counters.malformed_pdus =
                    self.error_counters.malformed_pdus.saturating_add(1);
                return self.fail_with_disconnect(
                    DisconnectionReason::ProtocolVersionError,
                    ConnectionError::ProtocolViolation,
                );
            }
            Err(PacketError::InvalidConfirmedSequence) => {
                self.error_counters.ec_cs = self.error_counters.ec_cs.saturating_add(1);
                self.error_counters.sequence_failures =
                    self.error_counters.sequence_failures.saturating_add(1);
                return self.fail_with_disconnect(
                    DisconnectionReason::ConnectionSetupSequenceError,
                    ConnectionError::ProtocolViolation,
                );
            }
            Err(error) => {
                self.error_counters.malformed_pdus =
                    self.error_counters.malformed_pdus.saturating_add(1);
                return Err(ConnectionError::Packet(error));
            }
        };

        self.handle_packet(packet)
    }

    fn handle_packet(&mut self, packet: Packet) -> Result<(), ConnectionError> {
        if self.state_machine.current_state == RastaState::Closed
            || (self.state_machine.current_state == RastaState::Down
                && packet.packet_type != PacketType::ConnectionRequest)
        {
            return Ok(());
        }
        let local_now = self.clock.now_ms();
        if self.validate_confirmation(&packet).is_err() {
            self.error_counters.ec_cs = self.error_counters.ec_cs.saturating_add(1);
            self.error_counters.sequence_failures =
                self.error_counters.sequence_failures.saturating_add(1);
            return Ok(());
        }

        let initializes_sequence = matches!(
            packet.packet_type,
            PacketType::ConnectionRequest | PacketType::ConnectionResponse
        ) || (packet.packet_type == PacketType::RetransmissionResponse
            && self.state_machine.current_state == RastaState::RetransmissionRequested);
        if !initializes_sequence
            && !self
                .sequence
                .validate_range(packet.sequence_number, self.n_send_max)
        {
            self.error_counters.ec_sn = self.error_counters.ec_sn.saturating_add(1);
            self.error_counters.sequence_failures =
                self.error_counters.sequence_failures.saturating_add(1);
            return Ok(());
        }
        let in_sequence = initializes_sequence
            || packet.packet_type == PacketType::DisconnectionRequest
            || packet.sequence_number == self.sequence.expected_rx();

        let version_ok = match packet.validate_structure() {
            Ok(()) => true,
            Err(PacketError::UnsupportedProtocolVersion) => false,
            Err(error) => return Err(ConnectionError::Packet(error)),
        };
        let initial_decision =
            self.table_18_packet_decision(&packet, in_sequence, true, version_ok);
        if initial_decision.action == SrAction::Ignore {
            return Ok(());
        }
        let outgoing_epoch_before = self.outgoing_confirmation_epoch;
        let previous_ctsr = self.ctsr;
        let regularly_accepted = matches!(
            initial_decision.action,
            SrAction::SendConnectionResponse
                | SrAction::SendHeartbeat
                | SrAction::AcceptHeartbeat
                | SrAction::DeliverData
                | SrAction::ServeRetransmission
                | SrAction::BeginRetransmission
        );

        let incoming_timer_duration =
            match self.confirmed_timestamp_timer_duration(&packet, local_now) {
                Ok(duration) => duration,
                Err(ConfirmedTimestampError::Sequence) => {
                    let decision =
                        self.table_18_packet_decision(&packet, in_sequence, false, version_ok);
                    return self.fail_with_disconnect(
                        decision
                            .reason
                            .unwrap_or(DisconnectionReason::ProtocolSequenceError),
                        ConnectionError::ProtocolViolation,
                    );
                }
                Err(ConfirmedTimestampError::Timeout) => {
                    self.error_counters.timeout_disconnects =
                        self.error_counters.timeout_disconnects.saturating_add(1);
                    let decision = StateMachine::decide(
                        self.state_machine.current_state,
                        self.role(),
                        SrEvent::IncomingTimeout,
                    );
                    return self.fail_with_disconnect(
                        decision
                            .reason
                            .unwrap_or(DisconnectionReason::IncomingTimeout),
                        ConnectionError::SafetyTimeout,
                    );
                }
            };

        let action = initial_decision.action;
        let adopts_before_response = initializes_sequence
            && matches!(
                action,
                SrAction::SendConnectionResponse | SrAction::SendHeartbeat
            );
        // An in-sequence RetransmissionRequest is served synchronously inside
        // `process_packet_payload`, and every PDU of that response train
        // confirms our last received sequence. That sequence must therefore
        // include this very RetrReq before the train is built; otherwise the
        // train confirms the prior sequence and the requester rejects it.
        let adopts_in_sequence_before_response = in_sequence
            && !initializes_sequence
            && matches!(
                action,
                SrAction::ServeRetransmission | SrAction::ServeAndRequestRetransmission
            );
        let sequence_before_action = self.sequence;
        let last_timestamp_before_action = self.last_received_timestamp;
        if adopts_before_response {
            self.sequence.accept_initial_rx(packet.sequence_number);
            self.last_received_timestamp = packet.timestamp;
        } else if adopts_in_sequence_before_response {
            if self.sequence.validate_rx(packet.sequence_number) != SequenceResult::Ok {
                return Err(ConnectionError::ProtocolViolation);
            }
            self.last_received_timestamp = packet.timestamp;
        }
        if let Err(error) = self.process_packet_payload(&packet, initial_decision) {
            if adopts_before_response || adopts_in_sequence_before_response {
                self.sequence = sequence_before_action;
                self.last_received_timestamp = last_timestamp_before_action;
            }
            return Err(error);
        }
        if matches!(
            action,
            SrAction::RequestRetransmission
                | SrAction::Ignore
                | SrAction::SendDisconnection
                | SrAction::AcceptDisconnection
        ) {
            return Ok(());
        }
        if initializes_sequence {
            if !adopts_before_response {
                self.sequence.accept_initial_rx(packet.sequence_number);
                // Connection and retransmission responses establish a fresh
                // receive-sequence reference.  Their timestamp must be
                // adopted at the same commit point so the next outgoing PDU
                // echoes a CTSPDU matching its CSPDU.  Keeping an older
                // timestamp here makes a repeated RetrReq fail the peer's
                // confirmation-integrity check after a lost RetrData PDU.
                self.last_received_timestamp = packet.timestamp;
            }
        } else if in_sequence {
            if !adopts_in_sequence_before_response {
                if self.sequence.validate_rx(packet.sequence_number) != SequenceResult::Ok {
                    return Err(ConnectionError::ProtocolViolation);
                }
                self.last_received_timestamp = packet.timestamp;
            }
            if let Some(duration) = incoming_timer_duration {
                self.ctsr = packet.confirmed_timestamp;
                self.start_incoming_timer(local_now, duration);
            }
        }
        self.commit_confirmation(&packet);
        if is_timeout_related(packet.packet_type) {
            let sample = TimeoutTimingSample::from_timestamps(
                local_now,
                1,
                packet.confirmed_timestamp,
                previous_ctsr,
            );
            if let Some(diagnostics) = self.sr_timing_diagnostics.as_mut() {
                diagnostics
                    .observe_timeout_related(sample, self.error_counters)
                    .map_err(|_| ConnectionError::ProtocolViolation)?;
            }
        }
        if regularly_accepted {
            self.record_regularly_accepted_incoming(outgoing_epoch_before);
        }
        Ok(())
    }

    fn table_18_packet_decision(
        &self,
        packet: &Packet,
        in_sequence: bool,
        confirmed_timestamp_in_sequence: bool,
        version_ok: bool,
    ) -> Table18Decision {
        let event = match packet.packet_type {
            PacketType::ConnectionRequest => SrEvent::ConnectionRequest { version_ok },
            PacketType::ConnectionResponse => SrEvent::ConnectionResponse { version_ok },
            PacketType::RetransmissionRequest => SrEvent::RetransmissionRequest {
                in_sequence,
                data_available: self
                    .retransmission_data_available(packet.confirmed_sequence_number),
            },
            PacketType::RetransmissionResponse => SrEvent::RetransmissionResponse,
            PacketType::DisconnectionRequest => SrEvent::DisconnectionRequest,
            PacketType::Heartbeat => SrEvent::Heartbeat {
                in_sequence,
                confirmed_timestamp_in_sequence,
            },
            PacketType::Data => SrEvent::Data {
                in_sequence,
                confirmed_timestamp_in_sequence,
            },
            PacketType::RetransmittedData => SrEvent::RetransmittedData {
                in_sequence,
                confirmed_timestamp_in_sequence,
            },
        };
        StateMachine::decide(self.state_machine.current_state, self.role(), event)
    }

    fn confirmed_timestamp_timer_duration(
        &self,
        packet: &Packet,
        local_now: u32,
    ) -> Result<Option<u32>, ConfirmedTimestampError> {
        // DIN Table 15 analyses CTSPDU only for Heartbeat, Data, and
        // RetransmittedData. ConnReq, ConnResp, RetrReq, RetrResp, and DiscReq
        // bypass this check completely.
        if !is_timeout_related(packet.packet_type) {
            return Ok(None);
        }

        let forward = packet.confirmed_timestamp.wrapping_sub(self.ctsr);
        if forward >= 0x8000_0000 || forward >= self.t_max {
            return Err(ConfirmedTimestampError::Sequence);
        }

        let round_trip = local_now.wrapping_sub(packet.confirmed_timestamp);
        if round_trip >= 0x8000_0000 || round_trip >= self.t_max {
            return Err(ConfirmedTimestampError::Timeout);
        }
        if forward == 0 {
            Ok(None)
        } else {
            Ok(Some(self.t_max - round_trip))
        }
    }

    fn validate_confirmation(&self, packet: &Packet) -> Result<(), DisconnectionReason> {
        if packet.packet_type == PacketType::ConnectionRequest {
            return if packet.confirmed_sequence_number == 0 && packet.confirmed_timestamp == 0 {
                Ok(())
            } else {
                Err(DisconnectionReason::ConnectionSetupSequenceError)
            };
        }

        // RetransmissionRequest and RetransmissionResponse are deliberately
        // excluded here: during recovery (and especially simultaneous, both-
        // sided recovery) the sender may itself be missing PDUs, so its CSPDU
        // confirms the last *in-sequence* packet it received, which is
        // legitimately behind our SNT-1. They are validated by the general
        // confirmation-range rule below. ConnectionResponse and
        // DisconnectionRequest confirm our last-sent PDU exactly (CSPDU == SNT-1).
        if matches!(
            packet.packet_type,
            PacketType::ConnectionResponse | PacketType::DisconnectionRequest
        ) {
            let expected = self.sequence.next_tx_value().wrapping_sub(1);
            if packet.confirmed_sequence_number != expected {
                return Err(if packet.packet_type == PacketType::ConnectionResponse {
                    DisconnectionReason::ConnectionSetupSequenceError
                } else {
                    DisconnectionReason::ProtocolSequenceError
                });
            }
            // The confirmed timestamp must echo the TS we stamped on our
            // last-sent PDU (`expected`). Once the peer has already confirmed
            // that sequence, `sent_history` has cleared the record, so fall
            // back to `csr_timestamp`, which retains the peer's echo of that
            // exact TS. This mirrors the data-path branch below and is the
            // only source available for a fully confirmed sequence.
            let expected_timestamp = if expected == self.csr {
                Some(self.csr_timestamp)
            } else {
                self.sent_history.timestamp_for(expected)
            };
            if expected_timestamp != Some(packet.confirmed_timestamp) {
                return Err(if packet.packet_type == PacketType::ConnectionResponse {
                    DisconnectionReason::ConnectionSetupSequenceError
                } else {
                    DisconnectionReason::ProtocolSequenceError
                });
            }
            return Ok(());
        }

        let snt = self.sequence.next_tx_value();
        let outstanding_span = snt.wrapping_sub(self.csr);
        let confirmation_distance = packet.confirmed_sequence_number.wrapping_sub(self.csr);
        if outstanding_span == 0
            || outstanding_span >= 0x8000_0000
            || confirmation_distance >= outstanding_span
        {
            return Err(DisconnectionReason::ProtocolSequenceError);
        }

        let expected_timestamp = if confirmation_distance == 0 {
            Some(self.csr_timestamp)
        } else {
            self.sent_history
                .timestamp_for(packet.confirmed_sequence_number)
        };
        if packet.packet_type != PacketType::RetransmittedData
            && expected_timestamp != Some(packet.confirmed_timestamp)
        {
            return Err(DisconnectionReason::ProtocolSequenceError);
        }

        Ok(())
    }

    fn commit_confirmation(&mut self, packet: &Packet) {
        if matches!(
            packet.packet_type,
            PacketType::ConnectionRequest | PacketType::DisconnectionRequest
        ) {
            return;
        }
        let confirmation_distance = packet.confirmed_sequence_number.wrapping_sub(self.csr);
        if confirmation_distance == 0 {
            return;
        }
        self.csr = packet.confirmed_sequence_number;
        self.csr_timestamp = packet.confirmed_timestamp;
        self.retransmission
            .clear_up_to(packet.confirmed_sequence_number);
        let released = self
            .sent_history
            .clear_up_to(packet.confirmed_sequence_number);
        let released = u16::try_from(released).unwrap_or(u16::MAX);
        self.send_allowance_remaining = self
            .send_allowance_remaining
            .saturating_add(released)
            .min(self.remote_n_send_max);
    }

    fn process_packet_payload(
        &mut self,
        packet: &Packet,
        decision: Table18Decision,
    ) -> Result<(), ConnectionError> {
        let initial_state = self.state_machine.current_state;

        if decision.action == SrAction::SendDisconnection {
            return self.fail_with_disconnect(
                decision.reason.ok_or(ConnectionError::ProtocolViolation)?,
                ConnectionError::ProtocolViolation,
            );
        }

        match decision.action {
            SrAction::Ignore => Ok(()),
            SrAction::SendConnectionResponse => {
                self.apply_connection_payload(packet)?;
                let payload = self.connection_payload()?;
                self.send_prepared_packet(PacketType::ConnectionResponse, &payload)?;
                let now = self.clock.now_ms();
                self.ctsr = now;
                self.start_incoming_timer(now, self.t_max);
                self.apply_table_18_decision(decision)
            }
            SrAction::SendHeartbeat => {
                self.apply_connection_payload(packet)?;
                self.send_prepared_packet(PacketType::Heartbeat, &[])?;
                self.apply_table_18_decision(decision)
            }
            SrAction::AcceptHeartbeat => {
                self.event_counters.received_heartbeats =
                    self.event_counters.received_heartbeats.saturating_add(1);
                self.apply_table_18_decision(decision)
            }
            SrAction::DeliverData => {
                if self.application_message_count(packet)? > self.app_rx.remaining_capacity() {
                    return Err(ConnectionError::ReceiveQueueFull);
                }
                self.enqueue_application_data(packet)?;
                self.event_counters.received_data_pdus =
                    self.event_counters.received_data_pdus.saturating_add(1);
                self.apply_table_18_decision(decision)
            }
            SrAction::RequestRetransmission => self.request_retransmission(),
            SrAction::ServeRetransmission => {
                self.handle_retransmission_request(packet.confirmed_sequence_number)?;
                self.apply_table_18_decision(decision)
            }
            SrAction::ServeAndRequestRetransmission => {
                self.handle_retransmission_request(packet.confirmed_sequence_number)?;
                if matches!(
                    initial_state,
                    RastaState::Up | RastaState::RetransmissionRunning
                ) {
                    self.send_retransmission_request(decision)
                } else {
                    self.apply_table_18_decision(decision)
                }
            }
            SrAction::BeginRetransmission => self.apply_table_18_decision(decision),
            SrAction::AcceptDisconnection => {
                self.last_disconnection_received = Some(
                    packet
                        .disconnection_payload()
                        .map_err(ConnectionError::Packet)?,
                );
                self.apply_table_18_decision(decision)?;
                self.enter_closed();
                Ok(())
            }
            SrAction::SendDisconnection
            | SrAction::InitializeServer
            | SrAction::SendConnectionRequest
            | SrAction::SendData
            | SrAction::CloseWithoutMessage => Err(ConnectionError::StateTransitionInvalid),
        }
    }

    fn retransmission_data_available(&self, confirmed_sequence: u32) -> bool {
        let requested_sequence = confirmed_sequence.wrapping_add(1);
        let requested_type = self.sent_history.packet_type_for(requested_sequence);
        if requested_type.is_none() && self.retransmission.count() == 0 {
            return false;
        }
        !matches!(
            requested_type,
            Some(PacketType::Data | PacketType::RetransmittedData)
        ) || self.retransmission.get_packet(requested_sequence).is_some()
    }

    fn request_retransmission(&mut self) -> Result<(), ConnectionError> {
        let decision = StateMachine::decide(
            self.state_machine.current_state,
            self.role(),
            SrEvent::Data {
                in_sequence: false,
                confirmed_timestamp_in_sequence: true,
            },
        );
        self.send_retransmission_request(decision)
    }

    fn send_retransmission_request(
        &mut self,
        decision: Table18Decision,
    ) -> Result<(), ConnectionError> {
        if !matches!(
            decision.action,
            SrAction::RequestRetransmission | SrAction::ServeAndRequestRetransmission
        ) {
            return Err(ConnectionError::StateTransitionInvalid);
        }
        if let Err(error) = self.send_prepared_packet(PacketType::RetransmissionRequest, &[]) {
            self.retransmission_request_pending = true;
            return Err(error);
        }

        self.apply_table_18_decision(decision)?;
        self.retransmission_request_pending = false;
        Ok(())
    }

    fn handle_retransmission_request(
        &mut self,
        confirmed_sequence: u32,
    ) -> Result<(), ConnectionError> {
        let resume_state = self.state_machine.current_state;
        if !matches!(
            resume_state,
            RastaState::Up
                | RastaState::RetransmissionRequested
                | RastaState::RetransmissionRunning
        ) {
            return Err(ConnectionError::StateTransitionInvalid);
        }
        let requested_sequence = confirmed_sequence.wrapping_add(1);
        let retained_count = self.retransmission.count();
        let requested_type = self.sent_history.packet_type_for(requested_sequence);
        if requested_type.is_none() && retained_count == 0 {
            return self.fail_with_disconnect(
                DisconnectionReason::RetransmissionDataUnavailable,
                ConnectionError::ProtocolViolation,
            );
        }
        if matches!(
            requested_type,
            Some(PacketType::Data | PacketType::RetransmittedData)
        ) && self.retransmission.get_packet(requested_sequence).is_none()
        {
            return self.fail_with_disconnect(
                DisconnectionReason::RetransmissionDataUnavailable,
                ConnectionError::ProtocolViolation,
            );
        }

        let mut payloads = [[0u8; Packet::MAX_PAYLOAD_SIZE]; RetransmissionBuffer::CAPACITY];
        let mut payload_lengths = [0usize; RetransmissionBuffer::CAPACITY];
        let mut original_sequences = [0u32; RetransmissionBuffer::CAPACITY];
        let mut original_confirmed_timestamps = [0u32; RetransmissionBuffer::CAPACITY];
        let mut selected_count = 0usize;
        for index in 0..retained_count {
            let retained = match self.retransmission.packet_by_order(index) {
                Some(packet) => packet,
                None => {
                    return self.fail_with_disconnect(
                        DisconnectionReason::RetransmissionDataUnavailable,
                        ConnectionError::ProtocolViolation,
                    );
                }
            };
            if retained.sequence_number.wrapping_sub(requested_sequence) >= 0x8000_0000 {
                continue;
            }
            let source = retained
                .payload
                .get(..retained.payload_len)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            let destination = payloads
                .get_mut(selected_count)
                .ok_or(ConnectionError::ProtocolViolation)?
                .get_mut(..retained.payload_len)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            destination.copy_from_slice(source);
            *payload_lengths
                .get_mut(selected_count)
                .ok_or(ConnectionError::ProtocolViolation)? = retained.payload_len;
            *original_sequences
                .get_mut(selected_count)
                .ok_or(ConnectionError::ProtocolViolation)? = retained.sequence_number;
            *original_confirmed_timestamps
                .get_mut(selected_count)
                .ok_or(ConnectionError::ProtocolViolation)? = retained.confirmed_timestamp;
            selected_count = selected_count
                .checked_add(1)
                .ok_or(ConnectionError::ProtocolViolation)?;
        }

        // DIN 5.5.9 rule 4: an accepted RetrReq opens a fresh allowance of
        // exactly the peer's negotiated Nsendmax for the response train.
        self.send_allowance_remaining = self.remote_n_send_max;
        let previous_history = self.sent_history;
        let pending_local_request = if resume_state == RastaState::RetransmissionRequested {
            self.sent_history
                .record_for_type(PacketType::RetransmissionRequest)
        } else {
            None
        };
        self.sent_history.clear();
        if let Some(record) = pending_local_request {
            let slot = self
                .sent_history
                .available_slot()
                .ok_or(ConnectionError::BufferFull)?;
            self.sent_history.record_at(
                slot,
                record.sequence,
                record.timestamp,
                record.packet_type,
            )?;
        }
        if let Err(error) = self.send_prepared_packet(PacketType::RetransmissionResponse, &[]) {
            self.sent_history = previous_history;
            self.enter_closed();
            return Err(error);
        }
        for index in 0..selected_count {
            let payload_length = *payload_lengths
                .get(index)
                .ok_or(ConnectionError::ProtocolViolation)?;
            let payload = payloads
                .get(index)
                .ok_or(ConnectionError::ProtocolViolation)?
                .get(..payload_length)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            let original_sequence = *original_sequences
                .get(index)
                .ok_or(ConnectionError::ProtocolViolation)?;
            let original_confirmed_timestamp = *original_confirmed_timestamps
                .get(index)
                .ok_or(ConnectionError::ProtocolViolation)?;
            let original = self
                .retransmission
                .remove(original_sequence)
                .ok_or(ConnectionError::ProtocolViolation)?;
            if let Err(error) = self.send_prepared_packet_with_confirmed_timestamp(
                PacketType::RetransmittedData,
                payload,
                Some(original_confirmed_timestamp),
            ) {
                if !self.retransmission.store(original) {
                    self.enter_closed();
                    return Err(ConnectionError::ProtocolViolation);
                }
                self.enter_closed();
                return Err(error);
            }
        }
        if let Err(error) = self.send_prepared_packet(PacketType::Heartbeat, &[]) {
            self.enter_closed();
            return Err(error);
        }
        Ok(())
    }

    pub fn send_packet(
        &mut self,
        packet_type: PacketType,
        payload: &[u8],
    ) -> Result<(), ConnectionError> {
        if packet_type == PacketType::Data {
            if !self.application_data_may_be_adopted()? {
                return Ok(());
            }
            let encoded_length = payload
                .len()
                .checked_add(2)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            if encoded_length > Packet::MAX_PAYLOAD_SIZE {
                return Err(ConnectionError::InvalidPayloadSize);
            }
            let mut encoded = [0u8; Packet::MAX_PAYLOAD_SIZE];
            let payload_length =
                u16::try_from(payload.len()).map_err(|_| ConnectionError::InvalidPayloadSize)?;
            encoded
                .get_mut(..2)
                .ok_or(ConnectionError::InvalidPayloadSize)?
                .copy_from_slice(&payload_length.to_le_bytes());
            encoded
                .get_mut(2..encoded_length)
                .ok_or(ConnectionError::InvalidPayloadSize)?
                .copy_from_slice(payload);
            self.send_prepared_packet(
                packet_type,
                encoded
                    .get(..encoded_length)
                    .ok_or(ConnectionError::InvalidPayloadSize)?,
            )
        } else {
            self.send_prepared_packet(packet_type, payload)
        }
    }

    /// Sends one already packetized Table 16 Data payload without adding a
    /// second application-message length. The caller-provided CTSPDU belongs
    /// to the oldest adopted message and survives retry unchanged.
    pub(crate) fn send_packetized_data(
        &mut self,
        payload: &[u8],
        oldest_confirmed_timestamp: u32,
    ) -> Result<(), ConnectionError> {
        if !self.application_data_may_be_adopted()? {
            return Err(ConnectionError::StateTransitionInvalid);
        }
        self.send_prepared_packet_with_confirmed_timestamp(
            PacketType::Data,
            payload,
            Some(oldest_confirmed_timestamp),
        )
    }

    fn send_prepared_packet(
        &mut self,
        packet_type: PacketType,
        payload: &[u8],
    ) -> Result<(), ConnectionError> {
        self.send_prepared_packet_with_confirmed_timestamp(packet_type, payload, None)
    }

    fn send_prepared_packet_with_confirmed_timestamp(
        &mut self,
        packet_type: PacketType,
        payload: &[u8],
        confirmed_timestamp_override: Option<u32>,
    ) -> Result<(), ConnectionError> {
        if payload.len() > Packet::MAX_PAYLOAD_SIZE {
            return Err(ConnectionError::InvalidPayloadSize);
        }

        let retain = matches!(
            packet_type,
            PacketType::Data | PacketType::RetransmittedData
        );
        // DIN 5.5.1 item 5 and 5.5.9 rule 1 apply before assigning SNT to
        // every protocol message, including a terminal DiscReq. Rule 1 has
        // priority: an exhausted peer allowance must not be exceeded merely
        // because the state-machine action would otherwise disconnect.
        if self.send_allowance_remaining == 0 {
            return Err(ConnectionError::BufferFull);
        }
        let history_slot = self
            .sent_history
            .available_slot()
            .ok_or(ConnectionError::BufferFull)?;

        let sequence = self.sequence.peek_tx();
        let timestamp = self.clock.now_ms();
        let mut packet_payload = [0u8; Packet::MAX_PAYLOAD_SIZE];
        packet_payload
            .get_mut(..payload.len())
            .ok_or(ConnectionError::InvalidPayloadSize)?
            .copy_from_slice(payload);
        let packet = Packet {
            packet_type,
            receiver_id: self.remote_id,
            sender_id: self.sender_id,
            sequence_number: sequence,
            confirmed_sequence_number: if packet_type == PacketType::ConnectionRequest {
                0
            } else {
                self.sequence.last_received_seq().unwrap_or(0)
            },
            timestamp,
            confirmed_timestamp: confirmed_timestamp_override
                .unwrap_or(self.last_received_timestamp),
            payload: packet_payload,
            payload_len: payload.len(),
        };

        if retain && !self.retransmission.store(packet.clone()) {
            return Err(ConnectionError::BufferFull);
        }

        let size = match packet.serialize(&mut self.tx_buffer, &self.safety_code) {
            Ok(size) => size,
            Err(error) => {
                if retain {
                    self.rollback_retained(sequence)?;
                }
                return Err(ConnectionError::Packet(error));
            }
        };
        let tx_slice = self
            .tx_buffer
            .get(..size)
            .ok_or(ConnectionError::BufferFull)?;
        if let Err(error) = self.redundancy.send(tx_slice) {
            if retain {
                self.rollback_retained(sequence)?;
            }
            return Err(ConnectionError::Transport(error));
        }

        self.sent_history
            .record_at(history_slot, sequence, timestamp, packet_type)?;
        self.send_allowance_remaining = self
            .send_allowance_remaining
            .checked_sub(1)
            .ok_or(ConnectionError::ProtocolViolation)?;
        self.sequence.commit_tx();
        self.record_successful_outgoing_confirmation(packet_type);
        match packet_type {
            PacketType::Heartbeat => {
                self.event_counters.sent_heartbeats =
                    self.event_counters.sent_heartbeats.saturating_add(1);
            }
            PacketType::Data | PacketType::RetransmittedData => {
                self.event_counters.sent_data_pdus =
                    self.event_counters.sent_data_pdus.saturating_add(1);
            }
            _ => {}
        }
        if self.heartbeat_is_enabled_in(self.state_machine.current_state)
            && packet_type != PacketType::DisconnectionRequest
        {
            self.heartbeat.reset();
        }
        Ok(())
    }

    fn rollback_retained(&mut self, sequence: u32) -> Result<(), ConnectionError> {
        self.retransmission
            .remove(sequence)
            .map(|_| ())
            .ok_or(ConnectionError::ProtocolViolation)
    }

    pub fn receive_data(&mut self, output: &mut [u8]) -> Result<usize, ConnectionError> {
        self.app_rx.dequeue(output).map_err(|error| match error {
            BufferError::Empty => ConnectionError::ReceiveQueueEmpty,
            BufferError::OutputTooSmall => ConnectionError::OutputTooSmall,
            BufferError::Full | BufferError::PayloadTooLarge | BufferError::InternalIndexError => {
                ConnectionError::ProtocolViolation
            }
        })
    }

    pub fn has_received_data(&self) -> bool {
        !self.app_rx.is_empty()
    }

    pub fn confirmed_by_peer(&self) -> u32 {
        self.csr
    }

    pub fn remote_send_window(&self) -> u16 {
        self.remote_n_send_max
    }

    fn enqueue_application_data(&mut self, packet: &Packet) -> Result<(), ConnectionError> {
        let mut offset = 0usize;
        while offset < packet.payload_len {
            let length_end = offset
                .checked_add(2)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            let length_bytes = packet
                .payload
                .get(offset..length_end)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            let message_length = packetized_message_length(length_bytes)?;
            let message_end = length_end
                .checked_add(message_length)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            let message = packet
                .payload
                .get(length_end..message_end)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            self.app_rx
                .enqueue(message)
                .map_err(|_| ConnectionError::ReceiveQueueFull)?;
            offset = message_end;
        }
        Ok(())
    }

    fn application_message_count(&self, packet: &Packet) -> Result<usize, ConnectionError> {
        let mut offset = 0usize;
        let mut count = 0usize;
        while offset < packet.payload_len {
            let length_end = offset
                .checked_add(2)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            let length_bytes = packet
                .payload
                .get(offset..length_end)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            let message_length = packetized_message_length(length_bytes)?;
            offset = length_end
                .checked_add(message_length)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
            if offset > packet.payload_len {
                return Err(ConnectionError::InvalidPayloadSize);
            }
            count = count
                .checked_add(1)
                .ok_or(ConnectionError::InvalidPayloadSize)?;
        }
        Ok(count)
    }

    fn connection_payload(&self) -> Result<[u8; Packet::CONNECTION_PAYLOAD_SIZE], ConnectionError> {
        // Uses the crate-wide checked-slice discipline (`.get_mut().ok_or()?`)
        // rather than direct indexing, so no production code path can panic on
        // an out-of-bounds slice even under a future change to the payload size.
        let mut payload = [0u8; Packet::CONNECTION_PAYLOAD_SIZE];
        payload
            .get_mut(0..4)
            .ok_or(ConnectionError::BufferFull)?
            .copy_from_slice(&Packet::PROTOCOL_VERSION);
        payload
            .get_mut(4..6)
            .ok_or(ConnectionError::BufferFull)?
            .copy_from_slice(&self.n_send_max.to_le_bytes());
        Ok(payload)
    }

    fn apply_connection_payload(&mut self, packet: &Packet) -> Result<(), ConnectionError> {
        let remote_window = packet
            .connection_receive_window()
            .map_err(ConnectionError::Packet)?;
        self.remote_n_send_max = remote_window;
        let outstanding = u16::try_from(self.sent_history.count()).unwrap_or(u16::MAX);
        self.send_allowance_remaining =
            remote_window.saturating_sub(outstanding.min(remote_window));
        Ok(())
    }

    fn send_disconnect_pdu(
        &mut self,
        reason: DisconnectionReason,
        detailed_reason: u16,
    ) -> Result<(), ConnectionError> {
        let payload = DisconnectionPayload {
            detailed_reason,
            reason,
        }
        .encode();
        self.send_prepared_packet(PacketType::DisconnectionRequest, &payload)
    }

    fn fail_with_disconnect(
        &mut self,
        reason: DisconnectionReason,
        error: ConnectionError,
    ) -> Result<(), ConnectionError> {
        let send_result = self.send_disconnect_pdu(reason, 0);
        self.enter_closed();
        match send_result {
            Ok(()) => Err(error),
            Err(send_error) => Err(send_error),
        }
    }

    fn enter_closed(&mut self) {
        if let Some(diagnostics) = self.sr_timing_diagnostics.as_mut() {
            diagnostics.close_connection(self.error_counters);
        }
        self.state_machine.current_state = RastaState::Closed;
        self.heartbeat.stop();
        self.incoming_timer_running = false;
        self.redundancy.close();
        self.retransmission_request_pending = false;
        self.application_data_pending = false;
        self.send_allowance_remaining = RetransmissionBuffer::CAPACITY as u16;
        self.incoming_without_acknowledgement = 0;
        self.mwa_confirmation_due = false;
        self.outgoing_confirmation_epoch = 0;
    }

    fn reset_session(&mut self) {
        self.heartbeat.stop();
        self.redundancy.open();
        self.redundancy.reset_session();
        self.sequence.reset();
        self.retransmission.clear();
        self.app_rx.clear();
        self.remote_n_send_max = RetransmissionBuffer::CAPACITY as u16;
        self.send_allowance_remaining = RetransmissionBuffer::CAPACITY as u16;
        self.csr = self.initial_csr;
        self.csr_timestamp = self.clock.now_ms();
        self.ctsr = self.clock.now_ms();
        self.last_received_timestamp = 0;
        self.incoming_timer_started_at = 0;
        self.incoming_timer_duration = 0;
        self.incoming_timer_running = false;
        self.sent_history.clear();
        self.retransmission_request_pending = false;
        self.application_data_pending = false;
        self.incoming_without_acknowledgement = 0;
        self.mwa_confirmation_due = false;
        self.outgoing_confirmation_epoch = 0;
        self.last_disconnection_received = None;
        self.event_counters = ProtocolEventCounters::default();
    }

    fn is_active(&self) -> bool {
        !matches!(
            self.state_machine.current_state,
            RastaState::Closed | RastaState::Down
        )
    }

    fn start_incoming_timer(&mut self, now_ms: u32, duration_ms: u32) {
        self.incoming_timer_started_at = now_ms;
        self.incoming_timer_duration = duration_ms;
        self.incoming_timer_running = true;
    }

    fn incoming_timer_expired(&self, now_ms: u32) -> bool {
        self.incoming_timer_running
            && now_ms.wrapping_sub(self.incoming_timer_started_at) >= self.incoming_timer_duration
    }
}

const fn is_timeout_related(packet_type: PacketType) -> bool {
    matches!(
        packet_type,
        PacketType::Heartbeat | PacketType::Data | PacketType::RetransmittedData
    )
}

fn packetized_message_length(bytes: &[u8]) -> Result<usize, ConnectionError> {
    let encoded: [u8; 2] = bytes
        .try_into()
        .map_err(|_| ConnectionError::InvalidPayloadSize)?;
    Ok(usize::from(u16::from_le_bytes(encoded)))
}

#[cfg(test)]
mod sr_timing_table_15_tests {
    use super::*;
    use crate::core::config::{RastaConfig, RedundancyConfig};
    use crate::core::diagnostics::{SrTimingDiagnostics, TimingBucketBoundaries};
    use rasta_platform::{ChannelId, TransportError};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::vec::Vec;

    #[derive(Clone)]
    struct WireTransport {
        id: ChannelId,
        enabled: bool,
        incoming: Rc<RefCell<VecDeque<Vec<u8>>>>,
        outgoing: Rc<RefCell<VecDeque<Vec<u8>>>>,
    }

    impl Transport for WireTransport {
        fn is_enabled(&self) -> bool {
            self.enabled
        }

        fn channel_id(&self) -> ChannelId {
            self.id
        }

        fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
            self.outgoing.borrow_mut().push_back(data.to_vec());
            Ok(())
        }

        fn receive(&mut self, buffer: &mut [u8]) -> Result<usize, TransportError> {
            let Some(frame) = self.incoming.borrow_mut().pop_front() else {
                return Ok(0);
            };
            let destination = buffer
                .get_mut(..frame.len())
                .ok_or(TransportError::BufferTooSmall)?;
            destination.copy_from_slice(&frame);
            Ok(frame.len())
        }
    }

    struct TestTimer;

    impl Timer for TestTimer {
        fn start(&mut self, _duration_ms: u32) {}

        fn expired(&self) -> bool {
            false
        }

        fn stop(&mut self) {}
    }

    struct FixedClock;

    impl Clock for FixedClock {
        fn now_ms(&self) -> u32 {
            60
        }
    }

    type TestConnection = RastaConnection<WireTransport, WireTransport, TestTimer, FixedClock>;
    type PeerRedundancy = RedundancyLayer<WireTransport, WireTransport>;

    fn disabled_transport() -> WireTransport {
        WireTransport {
            id: ChannelId::UNSPECIFIED,
            enabled: false,
            incoming: Rc::new(RefCell::new(VecDeque::new())),
            outgoing: Rc::new(RefCell::new(VecDeque::new())),
        }
    }

    fn table_15_fixture() -> (TestConnection, PeerRedundancy) {
        let peer_to_receiver = Rc::new(RefCell::new(VecDeque::new()));
        let receiver_to_peer = Rc::new(RefCell::new(VecDeque::new()));
        let receiver_transport = WireTransport {
            id: ChannelId::new(1).unwrap(),
            enabled: true,
            incoming: peer_to_receiver.clone(),
            outgoing: receiver_to_peer,
        };
        let peer_transport = WireTransport {
            id: ChannelId::new(1).unwrap(),
            enabled: true,
            incoming: Rc::new(RefCell::new(VecDeque::new())),
            outgoing: peer_to_receiver,
        };
        let config = RastaConfig {
            sender_id: 2,
            remote_id: 1,
            safety_code: SafetyCodeConfig::default(),
            redundancy: RedundancyConfig::default(),
            t_max: 100,
            initial_seq: 100,
            heartbeat_interval_ms: 25,
            n_send_max: 32,
            t_seq: 5,
        };
        let mut connection = RastaConnection::new(
            receiver_transport,
            disabled_transport(),
            TestTimer,
            FixedClock,
            config,
        );
        connection.redundancy.open();
        connection.state_machine.current_state = RastaState::Up;
        connection.sequence.accept_initial_rx(49);
        connection.csr = 99;
        connection.csr_timestamp = 10;
        connection.ctsr = 50;
        connection.start_incoming_timer(60, 100);
        let mut diagnostics =
            SrTimingDiagnostics::try_new(5, TimingBucketBoundaries::try_new(100, &[100]).unwrap())
                .unwrap();
        diagnostics.start_connection();
        connection.configure_sr_timing_diagnostics(diagnostics);

        let peer = RedundancyLayer::with_config(
            peer_transport,
            disabled_transport(),
            RedundancyConfig::default(),
        );
        (connection, peer)
    }

    fn packet(packet_type: PacketType, payload: &[u8]) -> Packet {
        let mut stored = [0u8; Packet::MAX_PAYLOAD_SIZE];
        stored
            .get_mut(..payload.len())
            .unwrap()
            .copy_from_slice(payload);
        Packet {
            packet_type,
            receiver_id: 2,
            sender_id: 1,
            sequence_number: 50,
            confirmed_sequence_number: 99,
            timestamp: 55,
            confirmed_timestamp: 10,
            payload: stored,
            payload_len: payload.len(),
        }
    }

    fn send_outer(peer: &mut PeerRedundancy, packet: &Packet) {
        let mut encoded = [0u8; 512];
        let length = packet
            .serialize(&mut encoded, &SafetyCodeConfig::default())
            .unwrap();
        peer.send(encoded.get(..length).unwrap()).unwrap();
    }

    #[test]
    fn table_15_exhaustively_bypasses_only_non_timeout_related_types() {
        let (connection, _) = table_15_fixture();
        let bypassed = [
            PacketType::ConnectionRequest,
            PacketType::ConnectionResponse,
            PacketType::RetransmissionRequest,
            PacketType::RetransmissionResponse,
            PacketType::DisconnectionRequest,
        ];
        for packet_type in bypassed {
            assert_eq!(
                connection.confirmed_timestamp_timer_duration(&packet(packet_type, &[]), 60),
                Ok(None)
            );
        }

        let checked = [
            PacketType::Heartbeat,
            PacketType::Data,
            PacketType::RetransmittedData,
        ];
        for packet_type in checked {
            assert_eq!(
                connection.confirmed_timestamp_timer_duration(&packet(packet_type, &[]), 60),
                Err(ConfirmedTimestampError::Sequence)
            );
        }
    }

    #[test]
    fn serialized_outer_disc_req_bypasses_table_15_but_heartbeat_is_checked() {
        let (mut disc_receiver, mut disc_peer) = table_15_fixture();
        let disc_payload = DisconnectionPayload {
            reason: DisconnectionReason::UserRequest,
            detailed_reason: 0,
        }
        .encode();
        send_outer(
            &mut disc_peer,
            &packet(PacketType::DisconnectionRequest, &disc_payload),
        );
        assert_eq!(disc_receiver.process(), Ok(()));
        assert_eq!(
            disc_receiver.state_machine.current_state,
            RastaState::Closed
        );
        let disc_report = disc_receiver.take_sr_timing_report().unwrap();
        assert_eq!(disc_report.observed_samples, 0);

        let (mut heartbeat_receiver, mut heartbeat_peer) = table_15_fixture();
        send_outer(&mut heartbeat_peer, &packet(PacketType::Heartbeat, &[]));
        assert_eq!(
            heartbeat_receiver.process(),
            Err(ConnectionError::ProtocolViolation)
        );
        assert_eq!(
            heartbeat_receiver.state_machine.current_state,
            RastaState::Closed
        );
        let heartbeat_report = heartbeat_receiver.take_sr_timing_report().unwrap();
        assert_eq!(heartbeat_report.observed_samples, 0);
    }
}
