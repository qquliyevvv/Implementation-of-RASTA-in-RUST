//! Standardized disconnection payloads and reasons.

use crate::core::error::PacketError;

/// Standardized disconnection reasons from DIN VDE V 0831-200, Table 10.
///
/// Value 1 is deliberately absent because the standard marks it as not in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum DisconnectionReason {
    /// The local user requested an orderly close.
    UserRequest = 0,
    /// A PDU type was invalid for the current connection state.
    UnexpectedMessageType = 2,
    /// Connection setup messages arrived in an invalid sequence.
    ConnectionSetupSequenceError = 3,
    /// The incoming-message supervision interval expired.
    IncomingTimeout = 4,
    /// The requested service is forbidden in the current state.
    ServiceNotAllowed = 5,
    /// The peer advertised an unsupported protocol version.
    ProtocolVersionError = 6,
    /// A requested retained data PDU was no longer available.
    RetransmissionDataUnavailable = 7,
    /// Sequence or confirmation processing detected a protocol error.
    ProtocolSequenceError = 8,
}

impl DisconnectionReason {
    /// Returns the standardized 16-bit reason value.
    pub const fn to_wire(self) -> u16 {
        self as u16
    }

    /// Decodes a standardized 16-bit reason value.
    ///
    /// Returns [`PacketError::InvalidDisconnectionReason`] for unassigned or
    /// reserved values, including value 1.
    pub fn from_wire(value: u16) -> Result<Self, PacketError> {
        match value {
            0 => Ok(Self::UserRequest),
            2 => Ok(Self::UnexpectedMessageType),
            3 => Ok(Self::ConnectionSetupSequenceError),
            4 => Ok(Self::IncomingTimeout),
            5 => Ok(Self::ServiceNotAllowed),
            6 => Ok(Self::ProtocolVersionError),
            7 => Ok(Self::RetransmissionDataUnavailable),
            8 => Ok(Self::ProtocolSequenceError),
            _ => Err(PacketError::InvalidDisconnectionReason),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Four-byte body of a `DisconnectionRequest` PDU (DIN table 10).
pub struct DisconnectionPayload {
    /// Project-specific detail code; zero when no additional detail is used.
    pub detailed_reason: u16,
    /// Standardized primary disconnection reason.
    pub reason: DisconnectionReason,
}

impl DisconnectionPayload {
    /// Exact encoded payload size in bytes.
    pub const WIRE_SIZE: usize = 4;

    /// Encodes detail and reason as little-endian 16-bit values.
    pub fn encode(self) -> [u8; Self::WIRE_SIZE] {
        let [detail_low, detail_high] = self.detailed_reason.to_le_bytes();
        let [reason_low, reason_high] = self.reason.to_wire().to_le_bytes();
        [detail_low, detail_high, reason_low, reason_high]
    }

    /// Decodes an exact four-byte disconnection payload.
    ///
    /// Returns [`PacketError::InvalidLength`] for any other size and forwards
    /// [`PacketError::InvalidDisconnectionReason`] for an unknown reason.
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketError> {
        if bytes.len() != Self::WIRE_SIZE {
            return Err(PacketError::InvalidLength);
        }
        let detailed_reason = u16::from_le_bytes(
            bytes
                .get(0..2)
                .ok_or(PacketError::InvalidLength)?
                .try_into()
                .map_err(|_| PacketError::InvalidLength)?,
        );
        let reason = DisconnectionReason::from_wire(u16::from_le_bytes(
            bytes
                .get(2..4)
                .ok_or(PacketError::InvalidLength)?
                .try_into()
                .map_err(|_| PacketError::InvalidLength)?,
        ))?;
        Ok(Self {
            detailed_reason,
            reason,
        })
    }
}
