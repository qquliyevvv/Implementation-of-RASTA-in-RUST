//! RaSTA message-type constants.

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// RaSTA Safety and Retransmission PDU type number.
///
/// Discriminants are the standardized decimal wire values.
pub enum PacketType {
    /// Opens a connection from the endpoint with the lower RaSTA identifier.
    ConnectionRequest = 6200,
    /// Accepts a valid connection request.
    ConnectionResponse = 6201,
    /// Requests replay beginning with a missing sequence number.
    RetransmissionRequest = 6212,
    /// Announces the start of a retransmission sequence.
    RetransmissionResponse = 6213,
    /// Closes a connection and carries a standardized reason.
    DisconnectionRequest = 6216,
    /// Keeps an idle connection alive and conveys confirmations.
    Heartbeat = 6220,
    /// Carries one or more packetized application messages.
    Data = 6240,
    /// Replays a retained data PDU after a retransmission request.
    RetransmittedData = 6241,
}

impl PacketType {
    /// Converts a 16-bit wire type to a known PDU type.
    ///
    /// Returns `None` for values not assigned by this implementation.
    pub fn from_u16(val: u16) -> Option<Self> {
        match val {
            6200 => Some(PacketType::ConnectionRequest),
            6201 => Some(PacketType::ConnectionResponse),
            6212 => Some(PacketType::RetransmissionRequest),
            6213 => Some(PacketType::RetransmissionResponse),
            6216 => Some(PacketType::DisconnectionRequest),
            6220 => Some(PacketType::Heartbeat),
            6240 => Some(PacketType::Data),
            6241 => Some(PacketType::RetransmittedData),
            _ => None,
        }
    }
}
