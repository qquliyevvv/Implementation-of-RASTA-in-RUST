//! PDU handling for the Safety and Retransmission layer.
//
// Compatibility-related fields are encoded little-endian. Payload bytes are
// opaque: the application layer decides their meaning and byte order.

use crate::core::disconnection::DisconnectionPayload;
use crate::core::error::PacketError;
use crate::core::message_type::PacketType;
use crate::core::safety_code::SafetyCodeConfig;

#[derive(Clone, Debug, PartialEq, Eq)]
/// Decoded Safety and Retransmission PDU with fixed payload storage.
///
/// Public header fields correspond to the 28-byte RaSTA header. Only the
/// prefix `payload[..payload_len]` is meaningful; construction is validated by
/// [`Self::serialize`] or the connection pipeline before use.
pub struct Packet {
    /// Destination RaSTA endpoint identifier.
    pub receiver_id: u32,
    /// Source RaSTA endpoint identifier.
    pub sender_id: u32,
    /// Sender's sequence number for this PDU.
    pub sequence_number: u32,
    /// Latest peer sequence number confirmed by the sender.
    pub confirmed_sequence_number: u32,
    /// Sender timestamp in protocol milliseconds.
    pub timestamp: u32,
    /// Timestamp associated with the confirmed peer PDU.
    pub confirmed_timestamp: u32,
    /// Standardized PDU message type.
    pub packet_type: PacketType,
    // Using fixed size array to avoid dynamic memory (Vec)
    /// Fixed payload storage; bytes beyond [`Self::payload_len`] are padding.
    pub payload: [u8; 256],
    /// Number of meaningful bytes in [`Self::payload`].
    pub payload_len: usize,
}

impl Packet {
    /// Serialized header size before payload and safety code.
    pub const HEADER_SIZE: usize = 28;
    /// Maximum payload bytes retained by one PDU.
    pub const MAX_PAYLOAD_SIZE: usize = 256;
    /// Required connection-request and connection-response payload size.
    pub const CONNECTION_PAYLOAD_SIZE: usize = 14;
    /// Four-byte protocol version accepted in connection PDUs.
    pub const PROTOCOL_VERSION: [u8; 4] = *b"0303";

    /// Parses and fully validates one complete serialized PDU.
    ///
    /// The declared length must equal `buffer.len()`. The safety code is
    /// checked before header and type-specific payload interpretation. Returns
    /// [`PacketError`] for truncation, framing, checksum, type, or payload
    /// violations.
    pub fn parse(buffer: &[u8], safety: &SafetyCodeConfig) -> Result<Packet, PacketError> {
        Self::parse_impl(buffer, safety, true, None)
    }

    /// Parses framing, verifies the safety code first, and decodes header
    /// fields without interpreting the message-specific payload. The
    /// connection receive pipeline uses this form so address/type/sequence
    /// checks retain the DIN 5.5.2 order; payload structure is checked only at
    /// the event action that consumes it.
    pub(crate) fn parse_for_protocol(
        buffer: &[u8],
        safety: &SafetyCodeConfig,
        expected_receiver_id: u32,
        expected_sender_id: u32,
    ) -> Result<Packet, PacketError> {
        Self::parse_impl(
            buffer,
            safety,
            false,
            Some((expected_receiver_id, expected_sender_id)),
        )
    }

    fn parse_impl(
        buffer: &[u8],
        safety: &SafetyCodeConfig,
        validate_payload_structure: bool,
        expected_ids: Option<(u32, u32)>,
    ) -> Result<Packet, PacketError> {
        let safety_code_size = safety.len();
        let minimum_size = Self::HEADER_SIZE
            .checked_add(safety_code_size)
            .ok_or(PacketError::InvalidLength)?;
        if buffer.len() < 2 {
            return Err(PacketError::BufferTooSmall);
        }

        let msg_len = read_u16(buffer, 0)? as usize;
        if msg_len < minimum_size {
            return Err(PacketError::InvalidLength);
        }
        if buffer.len() < msg_len {
            return Err(PacketError::BufferTooSmall);
        }
        if buffer.len() != msg_len {
            return Err(PacketError::InvalidLength);
        }

        let safety_code_start = msg_len
            .checked_sub(safety_code_size)
            .ok_or(PacketError::InvalidLength)?;
        let received_safety_code = buffer
            .get(safety_code_start..msg_len)
            .ok_or(PacketError::BufferTooSmall)?;

        if safety_code_size > 0 {
            let calc_bytes = safety.calculate(
                buffer
                    .get(0..safety_code_start)
                    .ok_or(PacketError::BufferTooSmall)?,
            );
            let expected = calc_bytes
                .get(..safety_code_size)
                .ok_or(PacketError::InvalidLength)?;
            if received_safety_code != expected {
                return Err(PacketError::ChecksumMismatch);
            }
        }

        // DIN 5.5.2 requires safety verification before interpreting the
        // address, type, sequence, or timestamp fields. In particular, an
        // undefined type protected by a bad safety code is a safety-code
        // failure, not an ECType event.
        let receiver_id = read_u32(buffer, 4)?;
        let sender_id = read_u32(buffer, 8)?;
        if expected_ids.is_some_and(|(expected_receiver, expected_sender)| {
            receiver_id != expected_receiver || sender_id != expected_sender
        }) {
            return Err(PacketError::InvalidAddress);
        }
        let type_val = read_u16(buffer, 2)?;
        let packet_type = PacketType::from_u16(type_val).ok_or(PacketError::InvalidType)?;
        let sequence_number = read_u32(buffer, 12)?;
        let confirmed_sequence_number = read_u32(buffer, 16)?;
        let timestamp = read_u32(buffer, 20)?;
        let confirmed_timestamp = read_u32(buffer, 24)?;

        let payload_len = safety_code_start
            .checked_sub(Self::HEADER_SIZE)
            .ok_or(PacketError::InvalidLength)?;
        if payload_len > Self::MAX_PAYLOAD_SIZE {
            return Err(PacketError::InvalidLength);
        }

        let mut payload = [0u8; Self::MAX_PAYLOAD_SIZE];
        if payload_len > 0 {
            let src = buffer
                .get(Self::HEADER_SIZE..safety_code_start)
                .ok_or(PacketError::BufferTooSmall)?;
            let dst = payload
                .get_mut(..payload_len)
                .ok_or(PacketError::BufferTooSmall)?;
            dst.copy_from_slice(src);
        }

        let packet = Packet {
            receiver_id,
            sender_id,
            sequence_number,
            confirmed_sequence_number,
            timestamp,
            confirmed_timestamp,
            packet_type,
            payload,
            payload_len,
        };
        if validate_payload_structure {
            packet.validate_structure()?;
        }
        Ok(packet)
    }

    /// Serializes one validated PDU and appends the configured safety code.
    ///
    /// Returns the number of bytes written. The caller must provide at least
    /// `HEADER_SIZE + payload_len + safety.len()` bytes. Invalid type-specific
    /// payloads return [`PacketError`]; a short destination returns
    /// [`PacketError::BufferTooSmall`].
    pub fn serialize(
        &self,
        buffer: &mut [u8],
        safety: &SafetyCodeConfig,
    ) -> Result<usize, PacketError> {
        self.validate_structure()?;
        let safety_code_size = safety.len();
        let msg_len = Self::HEADER_SIZE
            .checked_add(self.payload_len)
            .and_then(|length| length.checked_add(safety_code_size))
            .ok_or(PacketError::InvalidLength)?;
        let msg_len_u16 = u16::try_from(msg_len).map_err(|_| PacketError::InvalidLength)?;
        if buffer.len() < msg_len {
            return Err(PacketError::BufferTooSmall);
        }

        let len_bytes = msg_len_u16.to_le_bytes();
        buffer
            .get_mut(0..2)
            .ok_or(PacketError::BufferTooSmall)?
            .copy_from_slice(&len_bytes);

        let type_bytes = (self.packet_type as u16).to_le_bytes();
        buffer
            .get_mut(2..4)
            .ok_or(PacketError::BufferTooSmall)?
            .copy_from_slice(&type_bytes);

        buffer
            .get_mut(4..8)
            .ok_or(PacketError::BufferTooSmall)?
            .copy_from_slice(&self.receiver_id.to_le_bytes());

        buffer
            .get_mut(8..12)
            .ok_or(PacketError::BufferTooSmall)?
            .copy_from_slice(&self.sender_id.to_le_bytes());

        buffer
            .get_mut(12..16)
            .ok_or(PacketError::BufferTooSmall)?
            .copy_from_slice(&self.sequence_number.to_le_bytes());

        buffer
            .get_mut(16..20)
            .ok_or(PacketError::BufferTooSmall)?
            .copy_from_slice(&self.confirmed_sequence_number.to_le_bytes());

        buffer
            .get_mut(20..24)
            .ok_or(PacketError::BufferTooSmall)?
            .copy_from_slice(&self.timestamp.to_le_bytes());

        buffer
            .get_mut(24..28)
            .ok_or(PacketError::BufferTooSmall)?
            .copy_from_slice(&self.confirmed_timestamp.to_le_bytes());

        if self.payload_len > 0 {
            let src = self
                .payload
                .get(..self.payload_len)
                .ok_or(PacketError::InvalidLength)?;
            let payload_end = Self::HEADER_SIZE
                .checked_add(self.payload_len)
                .ok_or(PacketError::InvalidLength)?;
            let dst = buffer
                .get_mut(Self::HEADER_SIZE..payload_end)
                .ok_or(PacketError::BufferTooSmall)?;
            dst.copy_from_slice(src);
        }

        let safety_code_start = Self::HEADER_SIZE
            .checked_add(self.payload_len)
            .ok_or(PacketError::InvalidLength)?;
        if safety_code_size > 0 {
            let calc_bytes = safety.calculate(
                buffer
                    .get(0..safety_code_start)
                    .ok_or(PacketError::BufferTooSmall)?,
            );
            let src = calc_bytes
                .get(..safety_code_size)
                .ok_or(PacketError::InvalidLength)?;
            let safety_code_end = safety_code_start
                .checked_add(safety_code_size)
                .ok_or(PacketError::InvalidLength)?;
            buffer
                .get_mut(safety_code_start..safety_code_end)
                .ok_or(PacketError::BufferTooSmall)?
                .copy_from_slice(src);
        }

        Ok(msg_len)
    }

    /// Decodes the connection receive-window field from a connection PDU.
    ///
    /// Returns [`PacketError::InvalidType`] for another PDU type and validates
    /// the complete fourteen-byte connection payload before returning.
    pub fn connection_receive_window(&self) -> Result<u16, PacketError> {
        if !matches!(
            self.packet_type,
            PacketType::ConnectionRequest | PacketType::ConnectionResponse
        ) {
            return Err(PacketError::InvalidType);
        }
        self.validate_structure()?;
        read_u16(self.payload_bytes()?, 4)
    }

    /// Decodes the standardized body of a disconnection request.
    ///
    /// Returns [`PacketError::InvalidType`] unless this packet is a
    /// `DisconnectionRequest`, and propagates payload length/reason failures.
    pub fn disconnection_payload(&self) -> Result<DisconnectionPayload, PacketError> {
        if self.packet_type != PacketType::DisconnectionRequest {
            return Err(PacketError::InvalidType);
        }
        DisconnectionPayload::decode(self.payload_bytes()?)
    }

    fn payload_bytes(&self) -> Result<&[u8], PacketError> {
        self.payload
            .get(..self.payload_len)
            .ok_or(PacketError::InvalidLength)
    }

    pub(crate) fn validate_structure(&self) -> Result<(), PacketError> {
        if self.payload_len > Self::MAX_PAYLOAD_SIZE {
            return Err(PacketError::InvalidLength);
        }
        let payload = self.payload_bytes()?;
        match self.packet_type {
            PacketType::ConnectionRequest | PacketType::ConnectionResponse => {
                validate_connection_payload(payload)?;
                if self.packet_type == PacketType::ConnectionRequest
                    && (self.confirmed_sequence_number != 0 || self.confirmed_timestamp != 0)
                {
                    return Err(PacketError::InvalidConfirmedSequence);
                }
            }
            PacketType::RetransmissionRequest
            | PacketType::RetransmissionResponse
            | PacketType::Heartbeat => {
                if !payload.is_empty() {
                    return Err(PacketError::InvalidLength);
                }
            }
            PacketType::DisconnectionRequest => {
                DisconnectionPayload::decode(payload)?;
            }
            PacketType::Data | PacketType::RetransmittedData => {
                validate_data_packetization(payload)?;
            }
        }
        Ok(())
    }
}

fn validate_connection_payload(payload: &[u8]) -> Result<(), PacketError> {
    if payload.len() != Packet::CONNECTION_PAYLOAD_SIZE {
        return Err(PacketError::InvalidLength);
    }
    let version = payload.get(0..4).ok_or(PacketError::InvalidLength)?;
    if version != Packet::PROTOCOL_VERSION {
        return Err(PacketError::UnsupportedProtocolVersion);
    }
    if read_u16(payload, 4)? == 0 {
        return Err(PacketError::InvalidField);
    }
    if !payload
        .get(6..Packet::CONNECTION_PAYLOAD_SIZE)
        .ok_or(PacketError::InvalidLength)?
        .iter()
        .all(|byte| *byte == 0)
    {
        return Err(PacketError::InvalidField);
    }
    Ok(())
}

fn validate_data_packetization(payload: &[u8]) -> Result<(), PacketError> {
    if payload.is_empty() {
        return Err(PacketError::InvalidLength);
    }
    let mut offset = 0usize;
    while offset < payload.len() {
        let length_end = offset.checked_add(2).ok_or(PacketError::InvalidLength)?;
        if length_end > payload.len() {
            return Err(PacketError::InvalidLength);
        }
        let message_length = read_u16(payload, offset)? as usize;
        let message_end = length_end
            .checked_add(message_length)
            .ok_or(PacketError::InvalidLength)?;
        if message_end > payload.len() {
            return Err(PacketError::InvalidLength);
        }
        offset = message_end;
    }
    if offset != payload.len() {
        return Err(PacketError::InvalidLength);
    }
    Ok(())
}

fn read_u16(buffer: &[u8], offset: usize) -> Result<u16, PacketError> {
    let end = offset.checked_add(2).ok_or(PacketError::InvalidLength)?;
    let bytes = buffer.get(offset..end).ok_or(PacketError::BufferTooSmall)?;
    Ok(u16::from_le_bytes([
        *bytes.first().ok_or(PacketError::BufferTooSmall)?,
        *bytes.get(1).ok_or(PacketError::BufferTooSmall)?,
    ]))
}

fn read_u32(buffer: &[u8], offset: usize) -> Result<u32, PacketError> {
    let end = offset.checked_add(4).ok_or(PacketError::InvalidLength)?;
    let bytes = buffer.get(offset..end).ok_or(PacketError::BufferTooSmall)?;
    Ok(u32::from_le_bytes([
        *bytes.first().ok_or(PacketError::BufferTooSmall)?,
        *bytes.get(1).ok_or(PacketError::BufferTooSmall)?,
        *bytes.get(2).ok_or(PacketError::BufferTooSmall)?,
        *bytes.get(3).ok_or(PacketError::BufferTooSmall)?,
    ]))
}
