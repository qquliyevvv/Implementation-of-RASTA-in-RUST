//! Typed, allocation-free configuration for RaSTA protocol layers.

use crate::core::buffers::AppRxQueue;
use crate::core::diagnostics::{SrDiagnosticConfigError, TimingBucketBoundaries};
use crate::core::error::ConfigurationError;
use crate::core::retransmission::RetransmissionBuffer;
use crate::core::safety_code::SafetyCodeConfig;
use rasta_platform::ChannelId;

/// Maximum number of unconfirmed application-data PDUs retained by one
/// connection.
pub const MAX_SEND_WINDOW: u16 = RetransmissionBuffer::CAPACITY as u16;

/// Maximum number of application messages that can be released atomically from
/// one received SR PDU into the fixed application queue.
pub const MAX_PACKETIZATION_FACTOR: u16 = AppRxQueue::CAPACITY as u16;

/// Fixed project capacity for an SR diagnostic measurement window.
pub const MAX_DIAGNOSTIC_WINDOW: u32 = 40;

/// Maximum number of distinct outer sequence numbers retained for one
/// redundancy diagnostic measurement window.
pub const MAX_REDUNDANCY_DIAGNOSTIC_WINDOW: u32 = 40;

/// Fixed outer-layer defer queue size selected by this implementation.
pub const REDUNDANCY_DEFER_QUEUE_CAPACITY: u16 = 4;

/// Maximum physical transport channels compiled into one redundancy layer.
pub const MAX_PHYSICAL_CHANNELS: usize = 2;

/// Fixed-capacity set of enabled transport-channel identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportChannelSet {
    channel_ids: [ChannelId; MAX_PHYSICAL_CHANNELS],
    count: usize,
}

impl TransportChannelSet {
    /// Validates one or two nonzero, mutually distinct channel identities.
    pub fn try_new(channel_ids: &[ChannelId]) -> Result<Self, ConfigurationError> {
        if channel_ids.is_empty() {
            return Err(ConfigurationError::NoTransportChannel);
        }
        if channel_ids.len() > MAX_PHYSICAL_CHANNELS {
            return Err(ConfigurationError::TooManyTransportChannels);
        }
        let mut stored = [ChannelId::UNSPECIFIED; MAX_PHYSICAL_CHANNELS];
        for (index, channel_id) in channel_ids.iter().copied().enumerate() {
            if channel_id == ChannelId::UNSPECIFIED {
                return Err(ConfigurationError::UnspecifiedTransportChannel);
            }
            if stored
                .get(..index)
                .is_some_and(|prior| prior.contains(&channel_id))
            {
                return Err(ConfigurationError::DuplicateTransportChannel);
            }
            let destination = stored
                .get_mut(index)
                .ok_or(ConfigurationError::TooManyTransportChannels)?;
            *destination = channel_id;
        }
        Ok(Self {
            channel_ids: stored,
            count: channel_ids.len(),
        })
    }

    /// Returns the enabled channel identities without unused fixed slots.
    pub fn channel_ids(&self) -> &[ChannelId] {
        self.channel_ids.get(..self.count).unwrap_or(&[])
    }
}

/// Deployment identity of a RaSTA network.
///
/// DIN VDE V 0831-200 does not reserve a numeric value, so all `u32` values are
/// representable. Ambiguity is detected when network/safety bindings are
/// validated as a set with [`validate_network_bindings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct NetworkId(u32);

impl NetworkId {
    /// Creates a typed network identifier without inventing a range restriction
    /// absent from the protocol specification.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the deployed numeric identifier.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// One endpoint's project binding between network identity, endpoint identity,
/// and the network-specific modified-MD4 initial value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkBinding {
    /// RaSTA network containing the endpoint.
    network_id: NetworkId,
    /// Local sender identification within the network.
    sender_id: u32,
    /// Expected remote sender identification within the network.
    receiver_id: u32,
    /// Initial MD4 value biuniquely allocated to `network_id`.
    md4_initial_value: [u8; 16],
}

impl NetworkBinding {
    /// Creates one binding and rejects an endpoint pair whose identifiers are
    /// indistinguishable.
    pub const fn try_new(
        network_id: NetworkId,
        sender_id: u32,
        receiver_id: u32,
        md4_initial_value: [u8; 16],
    ) -> Result<Self, ConfigurationError> {
        if sender_id == receiver_id {
            return Err(ConfigurationError::DuplicateEndpointIdentifier);
        }
        Ok(Self {
            network_id,
            sender_id,
            receiver_id,
            md4_initial_value,
        })
    }

    /// Returns the bound RaSTA network identifier.
    pub const fn network_id(self) -> NetworkId {
        self.network_id
    }

    /// Returns the local endpoint identifier.
    pub const fn sender_id(self) -> u32 {
        self.sender_id
    }

    /// Returns the expected remote endpoint identifier.
    pub const fn receiver_id(self) -> u32 {
        self.receiver_id
    }

    /// Returns the network-specific modified-MD4 initial value.
    pub const fn md4_initial_value(self) -> [u8; 16] {
        self.md4_initial_value
    }
}

/// Validates a complete, caller-owned deployment map without allocation.
///
/// The network identifier ↔ MD4-initial-value relation must be biunique. A
/// repeated sender identifier in one network is also rejected as ambiguous.
pub fn validate_network_bindings(bindings: &[NetworkBinding]) -> Result<(), ConfigurationError> {
    for (index, left) in bindings.iter().enumerate() {
        for right in bindings.iter().skip(index.saturating_add(1)) {
            let same_network = left.network_id == right.network_id;
            let same_initial_value = left.md4_initial_value == right.md4_initial_value;
            if same_network != same_initial_value {
                return Err(ConfigurationError::AmbiguousNetworkSafetyBinding);
            }
            if same_network && left.sender_id == right.sender_id {
                return Err(ConfigurationError::DuplicateSenderIdentifier);
            }
        }
    }
    Ok(())
}

/// Integrity-code alternatives defined for redundancy PDUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedundancyCheckCode {
    /// No outer check code.
    None,
    /// CRC32, polynomial `0xEE5B42FD`.
    Crc32TypeB,
    /// CRC32, polynomial `0x1EDC6F41`.
    Crc32TypeC,
    /// CRC16, polynomial `0x1021`.
    Crc16TypeD,
    /// CRC16, polynomial `0x8005`.
    Crc16TypeE,
}

/// Configuration consumed by one redundancy layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedundancyConfig {
    /// Check code protecting each redundancy PDU.
    pub check_code: RedundancyCheckCode,
    /// `Ndiagnosis`: number of distinct incoming outer sequence numbers in one
    /// diagnostic measurement window. This is a count, not milliseconds.
    pub n_diagnose: u32,
}

impl Default for RedundancyConfig {
    fn default() -> Self {
        Self {
            check_code: RedundancyCheckCode::None,
            n_diagnose: MAX_REDUNDANCY_DIAGNOSTIC_WINDOW,
        }
    }
}

impl RedundancyConfig {
    /// Returns the wire length of the selected check code.
    pub fn check_code_len(&self) -> usize {
        match self.check_code {
            RedundancyCheckCode::None => 0,
            RedundancyCheckCode::Crc32TypeB | RedundancyCheckCode::Crc32TypeC => 4,
            RedundancyCheckCode::Crc16TypeD | RedundancyCheckCode::Crc16TypeE => 2,
        }
    }

    /// Rejects a window that cannot complete within the fixed forty-sequence
    /// diagnostic receipt capacity.
    pub const fn validate(&self) -> Result<(), ConfigurationError> {
        if self.n_diagnose == 0 || self.n_diagnose > MAX_REDUNDANCY_DIAGNOSTIC_WINDOW {
            return Err(ConfigurationError::InvalidRedundancyDiagnosticWindow);
        }
        Ok(())
    }
}

/// Wire- and timer-facing connection configuration retained for compatibility
/// with existing callers.
#[derive(Clone, Copy, Debug)]
pub struct RastaConfig {
    /// Local RaSTA endpoint identifier.
    pub sender_id: u32,
    /// Remote RaSTA endpoint identifier.
    pub remote_id: u32,
    /// Safety-code mode and network separation value.
    pub safety_code: SafetyCodeConfig,
    /// Outer redundancy-layer configuration.
    pub redundancy: RedundancyConfig,
    /// Maximum accepted age/incoming supervision interval in milliseconds.
    pub t_max: u32,
    /// Initial local SR sequence number.
    pub initial_seq: u32,
    /// `Th`, the maximum interval between outgoing PDUs, in milliseconds.
    pub heartbeat_interval_ms: u32,
    /// Locally advertised receive window `Nsendmax`, in messages.
    pub n_send_max: u16,
    /// Outer reordering timeout `Tseq`, in milliseconds.
    pub t_seq: u32,
}

impl RastaConfig {
    /// Validates fields consumed by the fixed-capacity protocol engine.
    ///
    /// In particular, values larger than [`MAX_SEND_WINDOW`] are rejected
    /// rather than silently clamped.
    pub const fn validate(&self) -> Result<(), ConfigurationError> {
        if self.sender_id == self.remote_id {
            return Err(ConfigurationError::DuplicateEndpointIdentifier);
        }
        if self.t_max == 0 {
            return Err(ConfigurationError::InvalidMaximumMessageAge);
        }
        if self.heartbeat_interval_ms == 0 || self.heartbeat_interval_ms >= self.t_max {
            return Err(ConfigurationError::InvalidHeartbeatInterval);
        }
        if self.t_seq == 0 {
            return Err(ConfigurationError::InvalidSequenceTimeout);
        }
        if self.n_send_max == 0 || self.n_send_max > MAX_SEND_WINDOW {
            return Err(ConfigurationError::InvalidSendWindow);
        }
        self.redundancy.validate()
    }
}

/// Application- and diagnosis-facing parameters from DIN Table 23 that are not
/// transmitted in the connection PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplicationConfig {
    /// `MWA`: received SR PDUs allowed without an additional acknowledgement.
    messages_without_acknowledgement: u16,
    /// `NmaxPacket`: maximum application messages per SR data PDU.
    max_packetization_factor: u16,
    /// `NdiagWindow`: timeout-related messages per SR measurement window.
    diagnostic_window: u32,
}

impl ApplicationConfig {
    /// Constructs and validates all application-facing fixed-capacity limits.
    pub const fn try_new(
        messages_without_acknowledgement: u16,
        n_send_max: u16,
        max_packetization_factor: u16,
        diagnostic_window: u32,
    ) -> Result<Self, ConfigurationError> {
        if messages_without_acknowledgement == 0 || messages_without_acknowledgement >= n_send_max {
            return Err(ConfigurationError::InvalidMessagesWithoutAcknowledgement);
        }
        if max_packetization_factor == 0 || max_packetization_factor > MAX_PACKETIZATION_FACTOR {
            return Err(ConfigurationError::InvalidPacketizationFactor);
        }
        if diagnostic_window == 0 || diagnostic_window > MAX_DIAGNOSTIC_WINDOW {
            return Err(ConfigurationError::InvalidDiagnosticWindow);
        }
        Ok(Self {
            messages_without_acknowledgement,
            max_packetization_factor,
            diagnostic_window,
        })
    }

    /// Returns `MWA` in received SR messages.
    pub const fn messages_without_acknowledgement(self) -> u16 {
        self.messages_without_acknowledgement
    }

    /// Returns `NmaxPacket` in application messages per SR PDU.
    pub const fn max_packetization_factor(self) -> u16 {
        self.max_packetization_factor
    }

    /// Returns `NdiagWindow` in timeout-related messages.
    pub const fn diagnostic_window(self) -> u32 {
        self.diagnostic_window
    }
}

/// Fully validated project configuration accepted by the strict application
/// service constructor.
#[derive(Clone, Copy, Debug)]
pub struct ProjectConfig {
    /// Network/endpoint/safety binding.
    network: NetworkBinding,
    /// Connection, timer, safety, and redundancy configuration.
    connection: RastaConfig,
    /// Application packetization/acknowledgement/diagnostic configuration.
    application: ApplicationConfig,
    /// Fixed, validated inclusive upper boundaries for both SR timing
    /// distributions. The final configured boundary is exactly `Tmax`.
    timing_buckets: TimingBucketBoundaries,
    /// Enabled physical transport-channel identities.
    transport_channels: TransportChannelSet,
}

impl ProjectConfig {
    /// Validates one complete connection configuration while preserving the
    /// historical constructor signature.
    ///
    /// This compatibility form selects one inclusive SR timing interval,
    /// `0..=Tmax`. Projects that require a finer distribution should use
    /// [`Self::try_new_with_timing_buckets`].
    pub fn try_new(
        network_id: NetworkId,
        connection: RastaConfig,
        messages_without_acknowledgement: u16,
        max_packetization_factor: u16,
        diagnostic_window: u32,
        transport_channels: TransportChannelSet,
    ) -> Result<Self, ConfigurationError> {
        let timing_bucket_upper_bounds_ms = [connection.t_max];
        Self::try_new_with_timing_buckets(
            network_id,
            connection,
            messages_without_acknowledgement,
            max_packetization_factor,
            diagnostic_window,
            &timing_bucket_upper_bounds_ms,
            transport_channels,
        )
    }

    /// Validates one complete connection configuration and project-selected
    /// inclusive upper boundaries for the `Trtd` and `Talive` distributions.
    ///
    /// The boundary slice is copied into fixed storage. It must contain one to
    /// eight strictly increasing values and its final value must equal
    /// `connection.t_max`.
    pub fn try_new_with_timing_buckets(
        network_id: NetworkId,
        connection: RastaConfig,
        messages_without_acknowledgement: u16,
        max_packetization_factor: u16,
        diagnostic_window: u32,
        timing_bucket_upper_bounds_ms: &[u32],
        transport_channels: TransportChannelSet,
    ) -> Result<Self, ConfigurationError> {
        connection.validate()?;
        let network = NetworkBinding::try_new(
            network_id,
            connection.sender_id,
            connection.remote_id,
            connection.safety_code.md4_initial_value,
        )?;
        let application = ApplicationConfig::try_new(
            messages_without_acknowledgement,
            connection.n_send_max,
            max_packetization_factor,
            diagnostic_window,
        )?;
        let timing_buckets =
            TimingBucketBoundaries::try_new(connection.t_max, timing_bucket_upper_bounds_ms)
                .map_err(map_sr_diagnostic_configuration_error)?;
        Ok(Self {
            network,
            connection,
            application,
            timing_buckets,
            transport_channels,
        })
    }

    /// Returns the validated network binding.
    pub const fn network(self) -> NetworkBinding {
        self.network
    }

    /// Returns the validated core connection configuration.
    pub const fn connection(self) -> RastaConfig {
        self.connection
    }

    /// Returns the validated application configuration.
    pub const fn application(self) -> ApplicationConfig {
        self.application
    }

    /// Returns the validated fixed SR timing-distribution boundaries.
    pub const fn timing_buckets(self) -> TimingBucketBoundaries {
        self.timing_buckets
    }

    /// Returns the validated physical transport-channel identities.
    pub const fn transport_channels(self) -> TransportChannelSet {
        self.transport_channels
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

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_connection() -> RastaConfig {
        RastaConfig {
            sender_id: 1,
            remote_id: 2,
            safety_code: SafetyCodeConfig::default(),
            redundancy: RedundancyConfig::default(),
            t_max: 2_000,
            initial_seq: 42,
            heartbeat_interval_ms: 500,
            n_send_max: MAX_SEND_WINDOW,
            t_seq: 100,
        }
    }

    #[test]
    fn send_window_is_rejected_instead_of_clamped() {
        let mut config = valid_connection();
        config.n_send_max = MAX_SEND_WINDOW + 1;
        assert_eq!(
            config.validate(),
            Err(ConfigurationError::InvalidSendWindow)
        );
        config.n_send_max = 0;
        assert_eq!(
            config.validate(),
            Err(ConfigurationError::InvalidSendWindow)
        );
    }

    #[test]
    fn application_capacity_boundaries_are_explicit() {
        assert!(ApplicationConfig::try_new(1, 2, 1, 1).is_ok());
        assert!(
            ApplicationConfig::try_new(
                MAX_SEND_WINDOW - 1,
                MAX_SEND_WINDOW,
                MAX_PACKETIZATION_FACTOR,
                MAX_DIAGNOSTIC_WINDOW,
            )
            .is_ok()
        );
        assert_eq!(
            ApplicationConfig::try_new(2, 2, 1, 1),
            Err(ConfigurationError::InvalidMessagesWithoutAcknowledgement)
        );
        assert_eq!(
            ApplicationConfig::try_new(1, 2, MAX_PACKETIZATION_FACTOR + 1, 1),
            Err(ConfigurationError::InvalidPacketizationFactor)
        );
        assert_eq!(
            ApplicationConfig::try_new(1, 2, 1, MAX_DIAGNOSTIC_WINDOW + 1),
            Err(ConfigurationError::InvalidDiagnosticWindow)
        );
    }

    #[test]
    fn redundancy_diagnostic_window_is_a_bounded_nonzero_count() {
        assert!(
            RedundancyConfig {
                n_diagnose: 1,
                ..RedundancyConfig::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            RedundancyConfig {
                n_diagnose: MAX_REDUNDANCY_DIAGNOSTIC_WINDOW,
                ..RedundancyConfig::default()
            }
            .validate()
            .is_ok()
        );
        assert_eq!(
            RedundancyConfig {
                n_diagnose: 0,
                ..RedundancyConfig::default()
            }
            .validate(),
            Err(ConfigurationError::InvalidRedundancyDiagnosticWindow)
        );
        assert_eq!(
            RedundancyConfig {
                n_diagnose: MAX_REDUNDANCY_DIAGNOSTIC_WINDOW + 1,
                ..RedundancyConfig::default()
            }
            .validate(),
            Err(ConfigurationError::InvalidRedundancyDiagnosticWindow)
        );
    }

    #[test]
    fn network_to_md4_binding_is_biunique() {
        let first = NetworkBinding::try_new(
            NetworkId::new(10),
            1,
            2,
            SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
        )
        .unwrap();
        let mut second_value = SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE;
        second_value[0] ^= 0xff;
        let mismatched_same_network =
            NetworkBinding::try_new(NetworkId::new(10), 3, 4, second_value).unwrap();
        assert_eq!(
            validate_network_bindings(&[first, mismatched_same_network]),
            Err(ConfigurationError::AmbiguousNetworkSafetyBinding)
        );

        let reused_initial = NetworkBinding::try_new(
            NetworkId::new(11),
            3,
            4,
            SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
        )
        .unwrap();
        assert_eq!(
            validate_network_bindings(&[first, reused_initial]),
            Err(ConfigurationError::AmbiguousNetworkSafetyBinding)
        );
    }

    #[test]
    fn strict_project_configuration_accepts_exact_capacity_boundaries() {
        let config = valid_connection();
        let project = ProjectConfig::try_new(
            NetworkId::new(7),
            config,
            MAX_SEND_WINDOW - 1,
            MAX_PACKETIZATION_FACTOR,
            MAX_DIAGNOSTIC_WINDOW,
            TransportChannelSet::try_new(&[ChannelId::new(1).unwrap()]).unwrap(),
        )
        .unwrap();
        assert_eq!(project.network().network_id().get(), 7);
        assert_eq!(project.connection().n_send_max, MAX_SEND_WINDOW);
        assert_eq!(project.timing_buckets().bucket_count(), 1);
        assert_eq!(
            project.timing_buckets().upper_bounds_array()[0],
            config.t_max
        );
    }

    #[test]
    fn strict_project_configuration_copies_valid_timing_buckets_ending_at_tmax() {
        let config = valid_connection();
        let project = ProjectConfig::try_new_with_timing_buckets(
            NetworkId::new(7),
            config,
            1,
            1,
            1,
            &[10, 100, 500, 2_000],
            TransportChannelSet::try_new(&[ChannelId::new(1).unwrap()]).unwrap(),
        )
        .unwrap();

        let boundaries = project.timing_buckets();
        assert_eq!(boundaries.bucket_count(), 4);
        assert_eq!(
            &boundaries.upper_bounds_array()[..boundaries.bucket_count()],
            &[10, 100, 500, 2_000]
        );
        assert_eq!(boundaries.t_max_ms(), config.t_max);
    }

    #[test]
    fn strict_project_configuration_rejects_invalid_timing_bucket_geometry() {
        let channels = TransportChannelSet::try_new(&[ChannelId::new(1).unwrap()]).unwrap();
        let construct = |boundaries: &[u32]| {
            ProjectConfig::try_new_with_timing_buckets(
                NetworkId::new(7),
                valid_connection(),
                1,
                1,
                1,
                boundaries,
                channels,
            )
        };

        assert!(matches!(
            construct(&[]),
            Err(ConfigurationError::InvalidTimingBucketCount)
        ));
        assert!(matches!(
            construct(&[10, 10, 2_000]),
            Err(ConfigurationError::NonIncreasingTimingBucketBoundary)
        ));
        assert!(matches!(
            construct(&[10, 1_999]),
            Err(ConfigurationError::TimingBucketMaximumMismatch)
        ));
        assert!(matches!(
            construct(&[1, 2, 3, 4, 5, 6, 7, 8, 2_000]),
            Err(ConfigurationError::InvalidTimingBucketCount)
        ));
    }

    #[test]
    fn transport_channel_identity_set_rejects_invalid_fixed_sets() {
        let one = ChannelId::new(1).unwrap();
        let two = ChannelId::new(2).unwrap();
        assert_eq!(
            TransportChannelSet::try_new(&[]),
            Err(ConfigurationError::NoTransportChannel)
        );
        assert_eq!(
            TransportChannelSet::try_new(&[ChannelId::UNSPECIFIED]),
            Err(ConfigurationError::UnspecifiedTransportChannel)
        );
        assert_eq!(
            TransportChannelSet::try_new(&[one, one]),
            Err(ConfigurationError::DuplicateTransportChannel)
        );
        assert_eq!(
            TransportChannelSet::try_new(&[one, two, ChannelId::new(3).unwrap()]),
            Err(ConfigurationError::TooManyTransportChannels)
        );
        let set = TransportChannelSet::try_new(&[one, two]).unwrap();
        assert_eq!(set.channel_ids(), &[one, two]);
    }
}
