//! Error types returned by RaSTA configuration, packet, and connection APIs.

use rasta_platform::TransportError;

/// Error returned when project data cannot be represented safely by the
/// fixed-capacity protocol core.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ConfigurationError {
    /// At least one enabled transport channel is required.
    NoTransportChannel,
    /// The project selected more channels than the fixed implementation owns.
    TooManyTransportChannels,
    /// An enabled channel used the reserved unspecified identity.
    UnspecifiedTransportChannel,
    /// Two enabled transport channels used the same identity.
    DuplicateTransportChannel,
    /// Enabled adapter identities do not match the validated project set.
    TransportChannelSetMismatch,
    /// Sender and receiver identifiers must identify different endpoints.
    DuplicateEndpointIdentifier,
    /// The network identifier to MD4-initial-value relation is not biunique.
    AmbiguousNetworkSafetyBinding,
    /// The same sender identifier occurs more than once in one network map.
    DuplicateSenderIdentifier,
    /// `Tmax` must be non-zero.
    InvalidMaximumMessageAge,
    /// `Th` must be non-zero and less than `Tmax` for this timer model.
    InvalidHeartbeatInterval,
    /// `Tseq` must be non-zero.
    InvalidSequenceTimeout,
    /// `Nsendmax` is zero or exceeds the fixed retransmission capacity.
    InvalidSendWindow,
    /// `MWA` is zero or is not strictly less than `Nsendmax`.
    InvalidMessagesWithoutAcknowledgement,
    /// `NmaxPacket` is zero or exceeds the fixed application receive capacity.
    InvalidPacketizationFactor,
    /// `NdiagWindow` is zero or exceeds its fixed measurement capacity.
    InvalidDiagnosticWindow,
    /// No SR timing interval was configured, or the fixed interval capacity
    /// was exceeded.
    InvalidTimingBucketCount,
    /// SR timing interval upper boundaries do not increase strictly.
    NonIncreasingTimingBucketBoundary,
    /// The last SR timing interval upper boundary is not exactly `Tmax`.
    TimingBucketMaximumMismatch,
    /// `Ndiagnosis` is zero or exceeds the fixed redundancy diagnostic capacity.
    InvalidRedundancyDiagnosticWindow,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// Failure detected while parsing, validating, or serializing a RaSTA PDU.
pub enum PacketError {
    /// The provided input or output buffer cannot contain the required PDU.
    BufferTooSmall,
    /// Sender or receiver identification did not match the configured peer.
    InvalidAddress,
    /// The wire message type is unknown or forbidden in the current structure.
    InvalidType,
    /// The received safety code does not match the calculated value.
    ChecksumMismatch,
    /// A declared or type-specific length is invalid.
    InvalidLength,
    /// A type-specific field contains a value forbidden by the wire format.
    InvalidField,
    /// The connection PDU protocol version differs from the supported version.
    UnsupportedProtocolVersion,
    /// The disconnection reason has no standardized wire representation.
    InvalidDisconnectionReason,
    /// A peer confirmation is outside the locally sent sequence interval.
    InvalidConfirmedSequence,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// Failure reported while advancing a RaSTA connection.
pub enum ConnectionError {
    /// A physical transport operation failed.
    Transport(TransportError),
    /// A received or generated PDU was invalid.
    Packet(PacketError),
    /// The PDU type is not accepted in the current protocol state.
    UnexpectedPacket,
    /// A fixed-capacity internal protocol buffer is full.
    BufferFull,
    /// A peer message violates a protocol invariant.
    ProtocolViolation,
    /// Time supervision detected an expired safety interval.
    SafetyTimeout,
    /// The requested protocol state transition is not defined.
    StateTransitionInvalid,
    /// An application payload exceeds the fixed wire capacity.
    InvalidPayloadSize,
    /// A received message remains queued, but the output slice is too small.
    OutputTooSmall,
    /// No application payload is currently queued for delivery.
    ReceiveQueueEmpty,
    /// The fixed application receive queue has no free slot.
    ReceiveQueueFull,
    /// No application notification is currently queued.
    NotificationQueueEmpty,
    /// A notification could not be retained in the fixed notification queue.
    NotificationQueueFull,
    /// The immediate-send compatibility service cannot honor this packetizing
    /// request. Strict callers receive an error rather than false success.
    UnsupportedPacketizingMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Reason a received timestamp failed RaSTA time supervision.
pub enum TimeSupervisionError {
    /// The message age exceeds the configured maximum age.
    TimestampTooOld,
    /// The timestamp is beyond the permitted future-clock tolerance.
    TimestampTooFarInFuture,
}
