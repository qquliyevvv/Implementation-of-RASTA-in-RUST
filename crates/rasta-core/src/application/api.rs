//! Allocation-free application services and notification value types.

use crate::core::config::{ApplicationConfig, MAX_SEND_WINDOW, NetworkId, ProjectConfig};
use crate::core::diagnostics::{
    SrDiagnosticConfigError, SrTimingDiagnosticReport, SrTimingDiagnostics, TimingBucketBoundaries,
};
use crate::core::disconnection::{DisconnectionPayload, DisconnectionReason};
use crate::core::error::{ConfigurationError, ConnectionError};
use crate::core::packetization::{
    MAX_PACKETIZED_PAYLOAD_SIZE, PacketizationBuffer, PacketizationDirective, PacketizationError,
    PacketizationState,
};
use crate::core::redundancy::RedundancyDiagnosticReport;
use crate::core::redundancy::{RedundancyChannelDiagnostics, RedundancyErrorCounters};
use crate::core::state_machine::RastaState;
use crate::core::{ProtocolErrorCounters, ProtocolEventCounters, RastaConnection};
use rasta_platform::{ChannelId, Clock, Timer, Transport};

/// Number of application notifications retained per service.
pub const NOTIFICATION_QUEUE_CAPACITY: usize = 16;

/// Application-visible connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionStatus {
    /// No connection is open.
    Closed,
    /// Server endpoint is waiting for a connection request.
    Down,
    /// Connection handshake is in progress.
    Opening,
    /// Connection is established.
    Up,
    /// A retransmission response is awaited.
    RetransmissionRequested,
    /// Retransmitted data is being accepted.
    RetransmissionRunning,
}

impl From<RastaState> for ConnectionStatus {
    fn from(state: RastaState) -> Self {
        match state {
            RastaState::Closed => Self::Closed,
            RastaState::Down => Self::Down,
            RastaState::Start => Self::Opening,
            RastaState::Up => Self::Up,
            RastaState::RetransmissionRequested => Self::RetransmissionRequested,
            RastaState::RetransmissionRunning => Self::RetransmissionRunning,
        }
    }
}

/// Identity tuple carried by application notifications and service reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionAddress {
    /// Local RaSTA sender identification.
    pub sender_id: u32,
    /// Remote RaSTA sender identification.
    pub receiver_id: u32,
    /// Project network identity when the strict constructor was used.
    pub network_id: Option<NetworkId>,
}

/// Snapshot returned by the `ConnectionStateRequest` equivalent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionState {
    /// Endpoint and network identity.
    pub address: ConnectionAddress,
    /// Current SR state.
    pub status: ConnectionStatus,
    /// Sent data PDUs retained because the peer has not confirmed them.
    pub local_buffer_used: u16,
    /// Unoccupied entries in the fixed local retransmission buffer.
    pub local_buffer_remaining: u16,
    /// Compile-time local retransmission capacity.
    pub local_buffer_capacity: u16,
    /// `Nsendmax` advertised by the peer, or the conservative initial value
    /// before connection negotiation completes.
    pub peer_receive_buffer_size: u16,
    /// Number of additional data PDUs allowed by the peer window at this
    /// instant.
    pub peer_window_remaining: u16,
}

/// Application control for SR packetization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketizingIndicator {
    /// Send the application message without waiting for another message.
    Complete,
    /// The application intends to provide another message for the same peer.
    MoreDataFollows,
}

/// Application-supplied detail for a user-requested disconnection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct DetailedReason(u16);

impl DetailedReason {
    /// No application-specific detail.
    pub const NONE: Self = Self(0);

    /// Creates an application-specific detail value.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Returns the exact value encoded in a disconnection PDU.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Notification that at least one application message awaits retrieval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveNotification {
    /// Connection containing the waiting message.
    pub address: ConnectionAddress,
}

/// Notification generated after an observable SR state change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionStateNotification {
    /// State and buffer/window snapshot after the transition.
    pub state: ConnectionState,
}

/// Allocation-free snapshot of safety/retransmission and redundancy
/// diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticSnapshot {
    /// SR validation and supervision errors.
    pub protocol_errors: ProtocolErrorCounters,
    /// SR heartbeat/data activity counters.
    pub protocol_events: ProtocolEventCounters,
    /// Outer-layer validation and capacity errors.
    pub redundancy_errors: RedundancyErrorCounters,
    /// Per-channel redundancy measurements.
    pub channels: [RedundancyChannelDiagnostics; 2],
    /// A just-completed, count-bounded redundancy measurement window. This is
    /// `None` for an on-demand snapshot taken between window completions.
    pub completed_redundancy_window: Option<RedundancyDiagnosticReport>,
    /// A just-completed or early-close SR `Trtd`/`Talive` measurement window.
    /// This is `None` for an on-demand snapshot between report notifications.
    pub completed_sr_timing_window: Option<SrTimingDiagnosticReport>,
    /// Number of SR timing reports dropped because their fixed report queue
    /// was not drained before another report was generated.
    pub sr_timing_report_overflows: u32,
}

/// Notification containing current diagnostic counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticNotification {
    /// Connection to which the diagnostics belong.
    pub address: ConnectionAddress,
    /// Individual transport channel for a lower-layer report, or `None` for
    /// an on-demand aggregate SR snapshot.
    pub transport_channel_id: Option<ChannelId>,
    /// Counter and channel snapshot.
    pub diagnostics: DiagnosticSnapshot,
}

/// Fixed-size application notification record.
#[expect(
    clippy::large_enum_variant,
    reason = "the no_std API retains diagnostic snapshots inline without allocation or indirection"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationNotification {
    /// Received application data awaits processing.
    Receive(ReceiveNotification),
    /// Connection state changed.
    ConnectionState(ConnectionStateNotification),
    /// Diagnostic data is available.
    Diagnostic(DiagnosticNotification),
}

struct NotificationQueue {
    entries: [Option<ApplicationNotification>; NOTIFICATION_QUEUE_CAPACITY],
    head: usize,
    tail: usize,
    count: usize,
}

impl NotificationQueue {
    const fn new() -> Self {
        Self {
            entries: [None; NOTIFICATION_QUEUE_CAPACITY],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn push(&mut self, notification: ApplicationNotification) -> Result<(), ConnectionError> {
        if self.count == NOTIFICATION_QUEUE_CAPACITY {
            return Err(ConnectionError::NotificationQueueFull);
        }
        let slot = self
            .entries
            .get_mut(self.tail)
            .ok_or(ConnectionError::NotificationQueueFull)?;
        *slot = Some(notification);
        self.tail = (self.tail + 1) % NOTIFICATION_QUEUE_CAPACITY;
        self.count += 1;
        Ok(())
    }

    fn pop(&mut self) -> Result<ApplicationNotification, ConnectionError> {
        if self.count == 0 {
            return Err(ConnectionError::NotificationQueueEmpty);
        }
        let slot = self
            .entries
            .get_mut(self.head)
            .ok_or(ConnectionError::NotificationQueueEmpty)?;
        let notification = slot.take().ok_or(ConnectionError::NotificationQueueEmpty)?;
        self.head = (self.head + 1) % NOTIFICATION_QUEUE_CAPACITY;
        self.count -= 1;
        Ok(notification)
    }

    const fn count(&self) -> usize {
        self.count
    }

    const fn remaining_capacity(&self) -> usize {
        NOTIFICATION_QUEUE_CAPACITY - self.count
    }
}

/// Application facade around one constant-memory RaSTA connection.
pub struct RastaService<T1: Transport, T2: Transport, TimerCtx: Timer, C: Clock> {
    connection: RastaConnection<T1, T2, TimerCtx, C>,
    network_id: Option<NetworkId>,
    application_config: Option<ApplicationConfig>,
    packetization: PacketizationBuffer,
    timing_buckets: Option<TimingBucketBoundaries>,
    notifications: NotificationQueue,
    receive_was_notified: bool,
    last_notified_status: ConnectionStatus,
}

impl<T1: Transport, T2: Transport, TimerCtx: Timer, C: Clock> RastaService<T1, T2, TimerCtx, C> {
    /// Constructs a service from a validated network and Table 23 project
    /// configuration.
    pub fn try_new_project(
        transport_a: T1,
        transport_b: T2,
        timer: TimerCtx,
        clock: C,
        project: ProjectConfig,
    ) -> Result<Self, ConfigurationError> {
        let connection = project.connection();
        connection.validate()?;
        let expected_channels = project.transport_channels();
        let mut actual_ids = [rasta_platform::ChannelId::UNSPECIFIED; 2];
        let mut actual_count = 0usize;
        for (enabled, channel_id) in [
            (transport_a.is_enabled(), transport_a.channel_id()),
            (transport_b.is_enabled(), transport_b.channel_id()),
        ] {
            if enabled {
                let destination = actual_ids
                    .get_mut(actual_count)
                    .ok_or(ConfigurationError::TooManyTransportChannels)?;
                *destination = channel_id;
                actual_count = actual_count.saturating_add(1);
            }
        }
        let actual_channels = crate::core::config::TransportChannelSet::try_new(
            actual_ids
                .get(..actual_count)
                .ok_or(ConfigurationError::TooManyTransportChannels)?,
        )?;
        if actual_channels != expected_channels {
            return Err(ConfigurationError::TransportChannelSetMismatch);
        }
        let application = project.application();
        let packetization = PacketizationBuffer::try_new(application.max_packetization_factor())
            .map_err(|_| ConfigurationError::InvalidPacketizationFactor)?;
        let mut connection =
            RastaConnection::new(transport_a, transport_b, timer, clock, connection);
        connection.configure_messages_without_acknowledgement(
            application.messages_without_acknowledgement(),
        );
        let sr_timing_diagnostics =
            SrTimingDiagnostics::try_new(application.diagnostic_window(), project.timing_buckets())
                .map_err(map_sr_diagnostic_configuration_error)?;
        connection.configure_sr_timing_diagnostics(sr_timing_diagnostics);
        let last_notified_status = connection.state_machine.current_state.into();
        Ok(Self {
            connection,
            network_id: Some(project.network().network_id()),
            application_config: Some(application),
            packetization,
            timing_buckets: Some(project.timing_buckets()),
            notifications: NotificationQueue::new(),
            receive_was_notified: false,
            last_notified_status,
        })
    }

    /// Implements the application `OpenConnection` service.
    pub fn open_connection(&mut self) -> Result<(), ConnectionError> {
        if matches!(
            self.status(),
            ConnectionStatus::Closed | ConnectionStatus::Down
        ) {
            self.clear_packetization();
        }
        self.connection.connect()?;
        self.synchronize_notifications()
    }

    /// Implements a graceful `CloseConnection` with detail value zero.
    pub fn close_connection(&mut self) -> Result<(), ConnectionError> {
        self.close_connection_with_reason(DetailedReason::NONE)
    }

    /// Implements `CloseConnection` and preserves the exact application detail
    /// value in the user-request disconnection PDU.
    pub fn close_connection_with_reason(
        &mut self,
        detailed_reason: DetailedReason,
    ) -> Result<(), ConnectionError> {
        let result = self
            .connection
            .disconnect_with_detailed_reason(detailed_reason.get());
        self.clear_packetization();
        result?;
        self.forward_sr_timing_diagnostic_report()?;
        self.synchronize_notifications()
    }

    /// Adopts one complete application message and flushes the current batch.
    pub fn send_data(&mut self, data: &[u8]) -> Result<(), ConnectionError> {
        self.stage_application_data(data, PacketizationDirective::Complete)
    }

    /// Sends with an explicit packetization instruction.
    ///
    /// `MoreDataFollows` retains the message until the application completes
    /// the batch, `NmaxPacket` is reached, capacity requires a rollover, or Th
    /// makes the pending Data outrank a Heartbeat.
    pub fn send_data_with_indicator(
        &mut self,
        data: &[u8],
        indicator: PacketizingIndicator,
    ) -> Result<(), ConnectionError> {
        let directive = match indicator {
            PacketizingIndicator::Complete => PacketizationDirective::Complete,
            PacketizingIndicator::MoreDataFollows => PacketizationDirective::MoreDataFollows,
        };
        self.stage_application_data(data, directive)
    }

    /// Advances protocol processing and publishes receive/state notifications.
    pub fn poll(&mut self) -> Result<(), ConnectionError> {
        self.clear_packetization_if_closed();
        match self.attempt_due_outgoing() {
            Ok(()) | Err(ConnectionError::BufferFull) => {}
            Err(error) => return Err(error),
        }

        let process_result = self.connection.process();
        self.clear_packetization_if_closed();
        process_result?;
        self.attempt_due_outgoing()?;
        self.forward_sr_timing_diagnostic_report()?;
        self.forward_redundancy_diagnostic_report()?;
        self.synchronize_notifications()
    }

    /// Retrieves one application message.
    ///
    /// A too-small output buffer is distinguished from an empty queue and the
    /// message remains queued for a later retry.
    pub fn receive_data(&mut self, output: &mut [u8]) -> Result<usize, ConnectionError> {
        match self.connection.receive_data(output) {
            Ok(length) => {
                self.receive_was_notified = false;
                Ok(length)
            }
            Err(error) => Err(error),
        }
    }

    /// Returns whether at least one received application message is queued.
    pub fn has_received_data(&self) -> bool {
        self.connection.has_received_data()
    }

    /// Returns the current application-visible state only.
    pub fn status(&self) -> ConnectionStatus {
        self.connection.state_machine.current_state.into()
    }

    /// Implements `ConnectionStateRequest`, including exact buffer and peer
    /// window counts.
    pub fn connection_state(&self) -> ConnectionState {
        let retained = self
            .connection
            .retransmission
            .count()
            .min(usize::from(MAX_SEND_WINDOW));
        let retained = u16::try_from(retained).unwrap_or(MAX_SEND_WINDOW);
        let pending = u16::from(!self.packetization.is_empty());
        let used = retained.saturating_add(pending).min(MAX_SEND_WINDOW);
        let peer_receive_buffer_size = self.connection.remote_send_window();
        ConnectionState {
            address: self.address(),
            status: self.status(),
            local_buffer_used: used,
            local_buffer_remaining: MAX_SEND_WINDOW.saturating_sub(used),
            local_buffer_capacity: MAX_SEND_WINDOW,
            peer_receive_buffer_size,
            peer_window_remaining: self.connection.peer_send_allowance_remaining(),
        }
    }

    /// Returns the strict application configuration, if this service was built
    /// from a [`ProjectConfig`].
    pub const fn application_config(&self) -> Option<ApplicationConfig> {
        self.application_config
    }

    /// Returns the validated SR timing-distribution boundaries when the
    /// strict project constructor was used.
    pub const fn timing_bucket_boundaries(&self) -> Option<TimingBucketBoundaries> {
        self.timing_buckets
    }

    /// Returns the number of retained notifications.
    pub const fn pending_notification_count(&self) -> usize {
        self.notifications.count()
    }

    /// Retrieves the oldest state, receive, or diagnostic notification.
    pub fn next_notification(&mut self) -> Result<ApplicationNotification, ConnectionError> {
        self.notifications.pop()
    }

    /// Queues an allocation-free snapshot for `diagnosticNotification`.
    pub fn request_diagnostic_notification(&mut self) -> Result<(), ConnectionError> {
        let notification = ApplicationNotification::Diagnostic(DiagnosticNotification {
            address: self.address(),
            transport_channel_id: None,
            diagnostics: self.diagnostic_snapshot(),
        });
        self.notifications.push(notification)
    }

    /// Returns current diagnostics without queueing a notification.
    pub fn diagnostic_snapshot(&self) -> DiagnosticSnapshot {
        DiagnosticSnapshot {
            protocol_errors: self.connection.error_counters,
            protocol_events: self.connection.event_counters,
            redundancy_errors: self.connection.redundancy.error_counters,
            channels: self.connection.redundancy.channel_diagnostics,
            completed_redundancy_window: None,
            completed_sr_timing_window: None,
            sr_timing_report_overflows: self.connection.sr_timing_report_overflows(),
        }
    }

    /// Returns the last standardized and detailed reason received from the
    /// peer, if any.
    pub fn last_disconnection_received(&self) -> Option<DisconnectionPayload> {
        self.connection.last_disconnection_received
    }

    /// Returns the standardized reason for the common graceful close service.
    pub const fn graceful_close_reason() -> DisconnectionReason {
        DisconnectionReason::UserRequest
    }

    /// Gives advanced users mutable access to the single protocol engine.
    pub fn get_connection_mut(&mut self) -> &mut RastaConnection<T1, T2, TimerCtx, C> {
        &mut self.connection
    }

    /// Gives advanced users read-only access to the single protocol engine.
    pub fn get_connection(&self) -> &RastaConnection<T1, T2, TimerCtx, C> {
        &self.connection
    }

    fn stage_application_data(
        &mut self,
        data: &[u8],
        directive: PacketizationDirective,
    ) -> Result<(), ConnectionError> {
        let encoded_length = data
            .len()
            .checked_add(2)
            .ok_or(ConnectionError::InvalidPayloadSize)?;
        if encoded_length > MAX_PACKETIZED_PAYLOAD_SIZE {
            return Err(ConnectionError::InvalidPayloadSize);
        }
        if self.packetization.is_ready() {
            // A previous send failed after this batch had already adopted its
            // application messages. `poll` retries that exact batch; accepting
            // another service call here would make a caller retry ambiguous.
            return Err(ConnectionError::BufferFull);
        }
        if !self.connection.application_data_may_be_adopted()? {
            self.clear_packetization_if_closed();
            return Ok(());
        }
        if self.packetization.is_empty()
            && self.connection.retransmission.count() >= usize::from(MAX_SEND_WINDOW)
        {
            return Err(ConnectionError::BufferFull);
        }

        let confirmed_timestamp = self.connection.application_data_confirmed_timestamp();
        let state = match self
            .packetization
            .stage(data, directive, confirmed_timestamp)
        {
            Ok(state) => state,
            Err(PacketizationError::TooLarge) if !self.packetization.is_empty() => {
                // Rollover consumes one retained-PDU slot for the old batch and
                // one local slot for the newly adopted batch. Do not partially
                // perform the service if fixed local capacity cannot hold both.
                if self.connection.retransmission.count()
                    >= usize::from(MAX_SEND_WINDOW.saturating_sub(1))
                {
                    return Err(ConnectionError::BufferFull);
                }
                self.packetization
                    .complete()
                    .map_err(map_packetization_error)?;
                self.connection.set_application_data_pending(true);
                self.flush_packetized_data()?;
                self.packetization
                    .stage(data, directive, confirmed_timestamp)
                    .map_err(map_packetization_error)?
            }
            Err(error) => return Err(map_packetization_error(error)),
        };

        self.connection.set_application_data_pending(true);
        if state == PacketizationState::Ready {
            self.flush_packetized_data()?;
        }
        Ok(())
    }

    fn flush_packetized_data(&mut self) -> Result<(), ConnectionError> {
        let batch = self
            .packetization
            .batch()
            .ok_or(ConnectionError::ProtocolViolation)?;
        let result = self
            .connection
            .send_packetized_data(batch.payload(), batch.oldest_confirmed_timestamp());
        if result.is_ok() {
            self.packetization.clear();
            self.connection.set_application_data_pending(false);
        }
        result
    }

    fn attempt_due_outgoing(&mut self) -> Result<(), ConnectionError> {
        if !self.packetization.is_empty()
            && (self.packetization.is_ready()
                || self.connection.pending_data_precedes_heartbeat()
                || self.connection.mwa_confirmation_due())
        {
            if !self.packetization.is_ready() {
                self.packetization
                    .complete()
                    .map_err(map_packetization_error)?;
            }
            return self.flush_packetized_data();
        }
        if self.packetization.is_empty() && self.connection.mwa_confirmation_due() {
            return self.connection.send_mwa_confirmation();
        }
        Ok(())
    }

    fn clear_packetization(&mut self) {
        self.packetization.clear();
        self.connection.set_application_data_pending(false);
    }

    fn clear_packetization_if_closed(&mut self) {
        if self.status() == ConnectionStatus::Closed {
            self.clear_packetization();
        }
    }

    fn address(&self) -> ConnectionAddress {
        ConnectionAddress {
            sender_id: self.connection.sender_id,
            receiver_id: self.connection.remote_id,
            network_id: self.network_id,
        }
    }

    fn synchronize_notifications(&mut self) -> Result<(), ConnectionError> {
        let current_status = self.status();
        if current_status != self.last_notified_status {
            let state = self.connection_state();
            self.notifications
                .push(ApplicationNotification::ConnectionState(
                    ConnectionStateNotification { state },
                ))?;
            self.last_notified_status = current_status;
        }

        if self.connection.has_received_data() && !self.receive_was_notified {
            self.notifications
                .push(ApplicationNotification::Receive(ReceiveNotification {
                    address: self.address(),
                }))?;
            self.receive_was_notified = true;
        }
        Ok(())
    }

    fn forward_redundancy_diagnostic_report(&mut self) -> Result<(), ConnectionError> {
        // Do not consume a report unless every configured per-channel
        // notification can be retained.
        let channel_ids = self.connection.redundancy.transport_channel_ids();
        let enabled_channels = self.connection.redundancy.enabled_channels();
        let required = channel_ids
            .iter()
            .zip(enabled_channels)
            .filter(|entry| entry.1 && *entry.0 != ChannelId::UNSPECIFIED)
            .count();
        if required == 0 {
            return Ok(());
        }
        if self.notifications.remaining_capacity() < required {
            return Err(ConnectionError::NotificationQueueFull);
        }
        let Some(report) = self.connection.redundancy.take_diagnostic_report() else {
            return Ok(());
        };
        let diagnostics = DiagnosticSnapshot {
            protocol_errors: self.connection.error_counters,
            protocol_events: self.connection.event_counters,
            redundancy_errors: self.connection.redundancy.error_counters,
            channels: self.connection.redundancy.channel_diagnostics,
            completed_redundancy_window: Some(report),
            completed_sr_timing_window: None,
            sr_timing_report_overflows: self.connection.sr_timing_report_overflows(),
        };
        for (channel_id, enabled) in report.channel_ids.into_iter().zip(report.enabled_channels) {
            if enabled && channel_id != ChannelId::UNSPECIFIED {
                self.notifications
                    .push(ApplicationNotification::Diagnostic(
                        DiagnosticNotification {
                            address: self.address(),
                            transport_channel_id: Some(channel_id),
                            diagnostics,
                        },
                    ))?;
            }
        }
        Ok(())
    }

    /// Publishes one core-generated SR timing report without allocating.
    /// The report is not removed from the core queue until notification
    /// capacity has been reserved.
    fn forward_sr_timing_diagnostic_report(&mut self) -> Result<(), ConnectionError> {
        if !self.connection.has_sr_timing_report() {
            return Ok(());
        }
        if self.notifications.remaining_capacity() == 0 {
            return Err(ConnectionError::NotificationQueueFull);
        }
        let report = self
            .connection
            .take_sr_timing_report()
            .ok_or(ConnectionError::ProtocolViolation)?;
        let report_overflows = self.connection.sr_timing_report_overflows();
        let diagnostics = DiagnosticSnapshot {
            protocol_errors: self.connection.error_counters,
            protocol_events: self.connection.event_counters,
            redundancy_errors: self.connection.redundancy.error_counters,
            channels: self.connection.redundancy.channel_diagnostics,
            completed_redundancy_window: None,
            completed_sr_timing_window: Some(report),
            sr_timing_report_overflows: report_overflows,
        };
        self.notifications
            .push(ApplicationNotification::Diagnostic(
                DiagnosticNotification {
                    address: self.address(),
                    transport_channel_id: None,
                    diagnostics,
                },
            ))?;
        Ok(())
    }
}

const fn map_sr_diagnostic_configuration_error(
    error: SrDiagnosticConfigError,
) -> ConfigurationError {
    match error {
        SrDiagnosticConfigError::InvalidWindowSize => ConfigurationError::InvalidDiagnosticWindow,
        SrDiagnosticConfigError::InvalidMaximumAge => ConfigurationError::InvalidMaximumMessageAge,
        SrDiagnosticConfigError::InvalidBucketCount => ConfigurationError::InvalidTimingBucketCount,
        SrDiagnosticConfigError::NonIncreasingBoundary => {
            ConfigurationError::NonIncreasingTimingBucketBoundary
        }
        SrDiagnosticConfigError::FinalBoundaryDoesNotMatchMaximumAge => {
            ConfigurationError::TimingBucketMaximumMismatch
        }
    }
}

const fn map_packetization_error(error: PacketizationError) -> ConnectionError {
    match error {
        PacketizationError::TooLarge => ConnectionError::InvalidPayloadSize,
        PacketizationError::Full => ConnectionError::BufferFull,
        PacketizationError::InvalidConfiguration
        | PacketizationError::Empty
        | PacketizationError::InternalInvariant => ConnectionError::ProtocolViolation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::{
        MAX_DIAGNOSTIC_WINDOW, MAX_PACKETIZATION_FACTOR, RastaConfig, RedundancyConfig,
        TransportChannelSet,
    };
    use crate::core::diagnostics::{SrTimingDiagnostics, SrTimingWindowEnd, TimeoutTimingSample};
    use crate::core::message_type::PacketType;
    use crate::core::pdu::Packet;
    use crate::core::safety_code::SafetyCodeConfig;
    use rasta_platform::{ChannelId, TransportError};
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::vec::Vec;

    struct IdleTransport {
        id: ChannelId,
        enabled: bool,
    }

    impl Transport for IdleTransport {
        fn is_enabled(&self) -> bool {
            self.enabled
        }

        fn channel_id(&self) -> ChannelId {
            self.id
        }

        fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
            Ok(())
        }

        fn receive(&mut self, _buffer: &mut [u8]) -> Result<usize, TransportError> {
            Ok(0)
        }
    }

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
            let Some(destination) = buffer.get_mut(..frame.len()) else {
                self.incoming.borrow_mut().push_front(frame);
                return Err(TransportError::BufferTooSmall);
            };
            destination.copy_from_slice(&frame);
            Ok(frame.len())
        }
    }

    struct TestTimer {
        expired: bool,
    }

    impl Timer for TestTimer {
        fn start(&mut self, _duration_ms: u32) {
            self.expired = false;
        }

        fn expired(&self) -> bool {
            self.expired
        }

        fn stop(&mut self) {
            self.expired = false;
        }
    }

    struct TestClock;

    impl Clock for TestClock {
        fn now_ms(&self) -> u32 {
            0
        }
    }

    #[derive(Clone)]
    struct SharedClock(Rc<Cell<u32>>);

    impl SharedClock {
        fn new(initial_ms: u32) -> Self {
            Self(Rc::new(Cell::new(initial_ms)))
        }

        fn set(&self, now_ms: u32) {
            self.0.set(now_ms);
        }
    }

    impl Clock for SharedClock {
        fn now_ms(&self) -> u32 {
            self.0.get()
        }
    }

    type WireService = RastaService<WireTransport, WireTransport, TestTimer, SharedClock>;

    struct ServicePair {
        server: WireService,
        client: WireService,
        server_clock: SharedClock,
        client_clock: SharedClock,
        server_to_client: Rc<RefCell<VecDeque<Vec<u8>>>>,
    }

    fn valid_config(sender_id: u32, remote_id: u32) -> RastaConfig {
        RastaConfig {
            sender_id,
            remote_id,
            safety_code: SafetyCodeConfig::default(),
            redundancy: RedundancyConfig::default(),
            t_max: 2_000,
            initial_seq: 100,
            heartbeat_interval_ms: 500,
            n_send_max: MAX_SEND_WINDOW,
            t_seq: 100,
        }
    }

    fn strict_service() -> RastaService<IdleTransport, IdleTransport, TestTimer, TestClock> {
        let connection = valid_config(2, 1);
        let project = ProjectConfig::try_new(
            NetworkId::new(77),
            connection,
            2,
            MAX_PACKETIZATION_FACTOR,
            MAX_DIAGNOSTIC_WINDOW,
            TransportChannelSet::try_new(&[ChannelId::new(1).unwrap()]).unwrap(),
        )
        .unwrap();
        RastaService::try_new_project(
            IdleTransport {
                id: ChannelId::new(1).unwrap(),
                enabled: true,
            },
            IdleTransport {
                id: ChannelId::UNSPECIFIED,
                enabled: false,
            },
            TestTimer { expired: false },
            TestClock,
            project,
        )
        .unwrap()
    }

    fn wire_project(
        sender_id: u32,
        remote_id: u32,
        diagnostic_window: u32,
        timing_buckets: &[u32],
    ) -> ProjectConfig {
        let mut connection = valid_config(sender_id, remote_id);
        connection.t_max = 100;
        connection.heartbeat_interval_ms = 25;
        connection.t_seq = 5;
        connection.initial_seq = if sender_id > remote_id { 1_000 } else { 2_000 };
        ProjectConfig::try_new_with_timing_buckets(
            NetworkId::new(77),
            connection,
            2,
            MAX_PACKETIZATION_FACTOR,
            diagnostic_window,
            timing_buckets,
            TransportChannelSet::try_new(&[ChannelId::new(1).unwrap()]).unwrap(),
        )
        .unwrap()
    }

    fn wire_transport(
        incoming: Rc<RefCell<VecDeque<Vec<u8>>>>,
        outgoing: Rc<RefCell<VecDeque<Vec<u8>>>>,
    ) -> WireTransport {
        WireTransport {
            id: ChannelId::new(1).unwrap(),
            enabled: true,
            incoming,
            outgoing,
        }
    }

    fn disabled_wire_transport() -> WireTransport {
        WireTransport {
            id: ChannelId::UNSPECIFIED,
            enabled: false,
            incoming: Rc::new(RefCell::new(VecDeque::new())),
            outgoing: Rc::new(RefCell::new(VecDeque::new())),
        }
    }

    fn service_pair(diagnostic_window: u32, timing_buckets: &[u32]) -> ServicePair {
        let server_to_client = Rc::new(RefCell::new(VecDeque::new()));
        let client_to_server = Rc::new(RefCell::new(VecDeque::new()));
        let server_clock = SharedClock::new(0);
        let client_clock = SharedClock::new(0);
        let server = RastaService::try_new_project(
            wire_transport(client_to_server.clone(), server_to_client.clone()),
            disabled_wire_transport(),
            TestTimer { expired: false },
            server_clock.clone(),
            wire_project(2, 1, diagnostic_window, timing_buckets),
        )
        .unwrap();
        let client = RastaService::try_new_project(
            wire_transport(server_to_client.clone(), client_to_server),
            disabled_wire_transport(),
            TestTimer { expired: false },
            client_clock.clone(),
            wire_project(1, 2, diagnostic_window, timing_buckets),
        )
        .unwrap();
        ServicePair {
            server,
            client,
            server_clock,
            client_clock,
            server_to_client,
        }
    }

    fn drain_notifications(service: &mut WireService) {
        while service.pending_notification_count() != 0 {
            service.next_notification().unwrap();
        }
    }

    fn take_timing_report(service: &mut WireService) -> Option<SrTimingDiagnosticReport> {
        let mut result = None;
        while service.pending_notification_count() != 0 {
            if let ApplicationNotification::Diagnostic(notification) =
                service.next_notification().unwrap()
                && notification.transport_channel_id.is_none()
                && notification
                    .diagnostics
                    .completed_sr_timing_window
                    .is_some()
            {
                result = notification.diagnostics.completed_sr_timing_window;
            }
        }
        result
    }

    fn establish_pair(pair: &mut ServicePair) {
        pair.server.open_connection().unwrap();
        pair.client.open_connection().unwrap();
        drain_notifications(&mut pair.server);
        drain_notifications(&mut pair.client);

        pair.server_clock.set(2);
        pair.server.poll().unwrap();
        drain_notifications(&mut pair.server);

        pair.client_clock.set(4);
        pair.client.poll().unwrap();
        drain_notifications(&mut pair.client);

        pair.server_clock.set(6);
        pair.server.poll().unwrap();
        drain_notifications(&mut pair.server);

        pair.client_clock.set(8);
        pair.client.poll().unwrap();
        drain_notifications(&mut pair.client);

        assert_eq!(pair.server.status(), ConnectionStatus::Up);
        assert_eq!(pair.client.status(), ConnectionStatus::Up);
    }

    fn inject_inner_packet(sender: &mut WireService, packet: &Packet) {
        let mut encoded = [0u8; 512];
        let length = packet
            .serialize(&mut encoded, &sender.connection.safety_code)
            .unwrap();
        sender
            .connection
            .redundancy
            .send(encoded.get(..length).unwrap())
            .unwrap();
    }

    #[test]
    fn configuration_rejects_unrepresentable_window_before_service_construction() {
        let mut config = valid_config(1, 2);
        config.n_send_max = MAX_SEND_WINDOW + 1;
        assert_eq!(
            config.validate(),
            Err(ConfigurationError::InvalidSendWindow)
        );
    }

    #[test]
    fn connection_state_reports_fixed_and_peer_windows() {
        let service = strict_service();
        let state = service.connection_state();
        assert_eq!(state.status, ConnectionStatus::Closed);
        assert_eq!(state.address.network_id, Some(NetworkId::new(77)));
        assert_eq!(state.local_buffer_used, 0);
        assert_eq!(state.local_buffer_remaining, MAX_SEND_WINDOW);
        assert_eq!(state.local_buffer_capacity, MAX_SEND_WINDOW);
        assert_eq!(state.peer_receive_buffer_size, MAX_SEND_WINDOW);
        assert_eq!(state.peer_window_remaining, MAX_SEND_WINDOW);
        let boundaries = service.timing_bucket_boundaries().unwrap();
        assert_eq!(boundaries.bucket_count(), 1);
        assert_eq!(boundaries.upper_bounds_array()[0], 2_000);
    }

    #[test]
    fn state_and_diagnostic_notifications_are_typed_and_fifo() {
        let mut service = strict_service();
        service.open_connection().unwrap();
        assert_eq!(service.status(), ConnectionStatus::Down);
        assert_eq!(service.pending_notification_count(), 1);
        assert!(matches!(
            service.next_notification(),
            Ok(ApplicationNotification::ConnectionState(
                ConnectionStateNotification {
                    state: ConnectionState {
                        status: ConnectionStatus::Down,
                        ..
                    }
                }
            ))
        ));
        service.request_diagnostic_notification().unwrap();
        assert!(matches!(
            service.next_notification(),
            Ok(ApplicationNotification::Diagnostic(_))
        ));
        assert_eq!(
            service.next_notification(),
            Err(ConnectionError::NotificationQueueEmpty)
        );
    }

    #[test]
    fn more_data_follows_is_retained_as_one_local_protocol_unit() {
        let mut service = strict_service();
        service.open_connection().unwrap();
        service.connection.force_state_for_test(RastaState::Up);
        assert_eq!(
            service.send_data_with_indicator(b"held", PacketizingIndicator::MoreDataFollows),
            Ok(())
        );
        assert_eq!(service.packetization.message_count(), 1);
        assert_eq!(service.connection.event_counters.sent_data_pdus, 0);
        assert_eq!(service.connection_state().local_buffer_used, 1);
        assert_eq!(DetailedReason::new(0x1234).get(), 0x1234);
    }

    #[test]
    fn fixed_notification_queue_reports_exhaustion() {
        let mut queue = NotificationQueue::new();
        let notification = ApplicationNotification::Receive(ReceiveNotification {
            address: ConnectionAddress {
                sender_id: 1,
                receiver_id: 2,
                network_id: None,
            },
        });
        for _ in 0..NOTIFICATION_QUEUE_CAPACITY {
            assert_eq!(queue.push(notification), Ok(()));
        }
        assert_eq!(
            queue.push(notification),
            Err(ConnectionError::NotificationQueueFull)
        );
    }

    #[test]
    fn sr_timing_report_and_overflow_state_are_exposed_in_notification() {
        let boundaries = TimingBucketBoundaries::try_new(2_000, &[100, 2_000]).unwrap();
        let mut accumulator = SrTimingDiagnostics::try_new(1, boundaries).unwrap();
        accumulator.start_connection();
        for _ in 0..9 {
            accumulator
                .observe_timeout_related(
                    TimeoutTimingSample {
                        trtd_ms: 100,
                        talive_ms: 101,
                    },
                    ProtocolErrorCounters {
                        ec_safety: 3,
                        ..ProtocolErrorCounters::default()
                    },
                )
                .unwrap();
        }

        let mut service = strict_service();
        service
            .connection
            .configure_sr_timing_diagnostics(accumulator);
        service.forward_sr_timing_diagnostic_report().unwrap();
        let notification = service.next_notification().unwrap();
        let ApplicationNotification::Diagnostic(notification) = notification else {
            panic!("expected SR diagnostic notification");
        };
        assert_eq!(notification.transport_channel_id, None);
        let report = notification.diagnostics.completed_sr_timing_window.unwrap();
        assert_eq!(report.window_end, SrTimingWindowEnd::Complete);
        assert_eq!(report.observed_samples, 1);
        assert_eq!(report.error_counters.ec_safety, 3);
        assert_eq!(notification.diagnostics.sr_timing_report_overflows, 7);

        let snapshot = service.diagnostic_snapshot();
        assert_eq!(snapshot.completed_sr_timing_window, None);
        assert_eq!(snapshot.sr_timing_report_overflows, 7);
    }

    #[test]
    fn full_notification_queue_rejects_sr_report_publication() {
        let mut service = strict_service();
        let notification = ApplicationNotification::Receive(ReceiveNotification {
            address: service.address(),
        });
        for _ in 0..NOTIFICATION_QUEUE_CAPACITY {
            service.notifications.push(notification).unwrap();
        }
        let boundaries = TimingBucketBoundaries::try_new(2_000, &[2_000]).unwrap();
        let mut accumulator = SrTimingDiagnostics::try_new(1, boundaries).unwrap();
        accumulator.start_connection();
        accumulator
            .observe_timeout_related(
                TimeoutTimingSample {
                    trtd_ms: 1,
                    talive_ms: 1,
                },
                ProtocolErrorCounters::default(),
            )
            .unwrap();
        service
            .connection
            .configure_sr_timing_diagnostics(accumulator);
        assert!(service.connection.has_sr_timing_report());

        assert_eq!(
            service.forward_sr_timing_diagnostic_report(),
            Err(ConnectionError::NotificationQueueFull)
        );
        assert!(service.connection.has_sr_timing_report());
        assert_eq!(service.connection.sr_timing_report_overflows(), 0);
    }

    #[test]
    fn real_wire_timing_window_uses_inclusive_buckets_and_resets() {
        let mut pair = service_pair(2, &[9, 12, 13, 100]);
        establish_pair(&mut pair);
        assert_eq!(
            pair.client.connection.sr_timing_observed_samples_for_test(),
            0
        );

        pair.server_clock.set(10);
        pair.server.send_data(b"first").unwrap();
        pair.client_clock.set(12);
        pair.client.poll().unwrap();
        assert_eq!(take_timing_report(&mut pair.client), None);

        pair.server_clock.set(14);
        pair.server.send_data(b"second").unwrap();
        pair.client_clock.set(16);
        pair.client.poll().unwrap();

        let report = take_timing_report(&mut pair.client).unwrap();
        assert_eq!(report.window_end, SrTimingWindowEnd::Complete);
        assert_eq!(report.observed_samples, 2);
        assert_eq!(report.trtd_counters, [1, 0, 1, 0, 0, 0, 0, 0]);
        assert_eq!(report.talive_counters, [0, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            pair.client.connection.sr_timing_observed_samples_for_test(),
            0
        );

        pair.server_clock.set(18);
        pair.server.send_data(b"next-window").unwrap();
        pair.client_clock.set(20);
        pair.client.poll().unwrap();
        assert_eq!(
            pair.client.connection.sr_timing_observed_samples_for_test(),
            1
        );
        assert_eq!(take_timing_report(&mut pair.client), None);
    }

    #[test]
    fn real_wire_duplicate_reject_and_table18_ignore_do_not_add_samples() {
        let mut pair = service_pair(40, &[100]);
        establish_pair(&mut pair);
        let baseline = pair.client.connection.sr_timing_observed_samples_for_test();

        pair.server_clock.set(10);
        pair.server.send_data(b"accepted").unwrap();
        let duplicate_outer = pair.server_to_client.borrow().back().cloned().unwrap();
        pair.client_clock.set(12);
        pair.client.poll().unwrap();
        let accepted_count = pair.client.connection.sr_timing_observed_samples_for_test();
        assert_eq!(accepted_count, baseline + 1);
        let mut output = [0u8; 32];
        assert_eq!(pair.client.receive_data(&mut output).unwrap(), 8);

        pair.server_to_client
            .borrow_mut()
            .push_back(duplicate_outer);
        pair.client_clock.set(13);
        pair.client.poll().unwrap();
        assert_eq!(
            pair.client.connection.sr_timing_observed_samples_for_test(),
            accepted_count
        );

        let invalid_address = Packet {
            packet_type: PacketType::Heartbeat,
            receiver_id: 999,
            sender_id: pair.server.connection.sender_id,
            sequence_number: pair.server.connection.sequence.peek_tx(),
            confirmed_sequence_number: 0,
            timestamp: 14,
            confirmed_timestamp: 0,
            payload: [0; Packet::MAX_PAYLOAD_SIZE],
            payload_len: 0,
        };
        inject_inner_packet(&mut pair.server, &invalid_address);
        pair.client_clock.set(14);
        pair.client.poll().unwrap();
        assert_eq!(pair.client.connection.error_counters.ec_address, 1);
        assert_eq!(
            pair.client.connection.sr_timing_observed_samples_for_test(),
            accepted_count
        );

        pair.client
            .connection
            .force_state_for_test(RastaState::RetransmissionRequested);
        pair.server_clock.set(15);
        pair.server.send_data(b"ignored-in-q").unwrap();
        pair.client_clock.set(16);
        pair.client.poll().unwrap();
        assert!(!pair.client.has_received_data());
        assert_eq!(
            pair.client.connection.sr_timing_observed_samples_for_test(),
            accepted_count
        );
    }

    #[test]
    fn real_wire_early_close_reports_partial_window_before_cleanup() {
        let mut pair = service_pair(5, &[100]);
        establish_pair(&mut pair);

        pair.server_clock.set(10);
        pair.server.send_data(b"partial").unwrap();
        pair.client_clock.set(12);
        pair.client.poll().unwrap();
        drain_notifications(&mut pair.client);

        pair.server_clock.set(14);
        pair.server.close_connection().unwrap();
        pair.client_clock.set(16);
        pair.client.poll().unwrap();

        let report = take_timing_report(&mut pair.client).unwrap();
        assert_eq!(report.window_end, SrTimingWindowEnd::EarlyConnectionClose);
        assert_eq!(report.observed_samples, 1);
        assert_eq!(pair.client.status(), ConnectionStatus::Closed);
    }

    #[test]
    fn real_wire_report_queue_overflow_is_counted_and_retained_reports_drain() {
        let mut pair = service_pair(1, &[100]);
        establish_pair(&mut pair);

        for index in 0..3u32 {
            pair.server_clock.set(10 + index * 2);
            pair.server.send_data(b"window").unwrap();
            pair.client_clock.set(11 + index * 2);
            pair.client.connection.process().unwrap();
        }

        assert!(pair.client.connection.has_sr_timing_report());
        assert_eq!(pair.client.connection.sr_timing_report_overflows(), 1);

        pair.client.poll().unwrap();
        let first = take_timing_report(&mut pair.client).unwrap();
        assert_eq!(first.window_end, SrTimingWindowEnd::Complete);
        assert_eq!(first.observed_samples, 1);
        pair.client.poll().unwrap();
        let second = take_timing_report(&mut pair.client).unwrap();
        assert_eq!(second.observed_samples, 1);
        assert!(!pair.client.connection.has_sr_timing_report());
        assert_eq!(
            pair.client.diagnostic_snapshot().sr_timing_report_overflows,
            1
        );
    }

    #[test]
    fn real_wire_notification_backpressure_retries_without_consuming_core_report() {
        let mut pair = service_pair(1, &[100]);
        establish_pair(&mut pair);
        let filler = ApplicationNotification::Receive(ReceiveNotification {
            address: pair.client.address(),
        });
        for _ in 0..NOTIFICATION_QUEUE_CAPACITY {
            pair.client.notifications.push(filler).unwrap();
        }

        pair.server_clock.set(10);
        pair.server.send_data(b"backpressure").unwrap();
        pair.client_clock.set(12);
        assert_eq!(
            pair.client.poll(),
            Err(ConnectionError::NotificationQueueFull)
        );
        assert!(pair.client.connection.has_sr_timing_report());

        pair.client.next_notification().unwrap();
        pair.client.next_notification().unwrap();
        pair.client.poll().unwrap();
        assert!(!pair.client.connection.has_sr_timing_report());
        let report = take_timing_report(&mut pair.client).unwrap();
        assert_eq!(report.window_end, SrTimingWindowEnd::Complete);
        assert_eq!(report.observed_samples, 1);
    }
}
