//! Fixed-memory staging of application messages into one SR data payload.
//!
//! Each adopted application message is prefixed with its two-byte little-endian
//! length. A batch never exceeds the 256-byte SR payload capacity and retains
//! the confirmed timestamp captured when its oldest message was adopted.

use crate::core::config::MAX_PACKETIZATION_FACTOR;

/// Maximum encoded payload of one packetized SR Data PDU.
pub const MAX_PACKETIZED_PAYLOAD_SIZE: usize = 256;

/// Application hint controlling when a staged batch becomes ready to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketizationDirective {
    /// More application messages for the same connection are expected.
    MoreDataFollows,
    /// This message completes the current batch.
    Complete,
}

/// State of a batch after adopting one application message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketizationState {
    /// The batch is retained while another application message is expected.
    Pending,
    /// The encoded payload is complete and may be sent.
    Ready,
}

/// Explicit staging failures; no failure partially adopts a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketizationError {
    /// `NmaxPacket` is zero or exceeds the compile-time message capacity.
    InvalidConfiguration,
    /// The current batch is already ready or has reached `NmaxPacket`.
    Full,
    /// The new message or resulting encoded payload cannot fit in 256 bytes.
    TooLarge,
    /// Completion was requested before any application message was adopted.
    Empty,
    /// A checked internal range or counter invariant was violated.
    InternalInvariant,
}

/// Borrowed view of a completed packetized payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketizedBatch<'a> {
    payload: &'a [u8],
    message_count: u16,
    oldest_confirmed_timestamp: u32,
}

impl<'a> PacketizedBatch<'a> {
    /// Returns concatenated two-byte lengths and application-message bytes.
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Returns the number of application messages encoded in this SR payload.
    pub const fn message_count(&self) -> u16 {
        self.message_count
    }

    /// Returns the CTSPDU value captured with the oldest application message.
    pub const fn oldest_confirmed_timestamp(&self) -> u32 {
        self.oldest_confirmed_timestamp
    }
}

/// Constant-memory packetization staging buffer for one connection.
///
/// A ready batch remains intact until [`Self::clear`] or [`Self::reset`] is
/// called. This lets a caller retry a failed transport send without rebuilding
/// the batch or changing its oldest-message CTSPDU.
pub struct PacketizationBuffer {
    bytes: [u8; MAX_PACKETIZED_PAYLOAD_SIZE],
    encoded_len: usize,
    message_count: u16,
    n_max_packet: u16,
    oldest_confirmed_timestamp: Option<u32>,
    ready: bool,
}

impl PacketizationBuffer {
    /// Constructs an empty staging buffer for `1..=MAX_PACKETIZATION_FACTOR`
    /// messages.
    pub const fn try_new(n_max_packet: u16) -> Result<Self, PacketizationError> {
        if n_max_packet == 0 || n_max_packet > MAX_PACKETIZATION_FACTOR {
            return Err(PacketizationError::InvalidConfiguration);
        }
        Ok(Self {
            bytes: [0; MAX_PACKETIZED_PAYLOAD_SIZE],
            encoded_len: 0,
            message_count: 0,
            n_max_packet,
            oldest_confirmed_timestamp: None,
            ready: false,
        })
    }

    /// Atomically adopts one application message.
    ///
    /// `confirmed_timestamp` is captured only for the first message. The batch
    /// becomes ready after `Complete`, after reaching `NmaxPacket`, or when less
    /// than the two-byte minimum encoding space remains.
    pub fn stage(
        &mut self,
        message: &[u8],
        directive: PacketizationDirective,
        confirmed_timestamp: u32,
    ) -> Result<PacketizationState, PacketizationError> {
        if self.ready || self.message_count >= self.n_max_packet {
            return Err(PacketizationError::Full);
        }

        let encoded_message_len = message
            .len()
            .checked_add(2)
            .ok_or(PacketizationError::TooLarge)?;
        let next_len = self
            .encoded_len
            .checked_add(encoded_message_len)
            .ok_or(PacketizationError::TooLarge)?;
        if next_len > MAX_PACKETIZED_PAYLOAD_SIZE {
            return Err(PacketizationError::TooLarge);
        }
        let message_len = u16::try_from(message.len()).map_err(|_| PacketizationError::TooLarge)?;
        let next_count = self
            .message_count
            .checked_add(1)
            .ok_or(PacketizationError::InternalInvariant)?;

        // Build the next state in a fixed stack value so every error leaves the
        // currently staged batch byte-for-byte unchanged.
        let mut next_bytes = self.bytes;
        let header_end = self
            .encoded_len
            .checked_add(2)
            .ok_or(PacketizationError::InternalInvariant)?;
        next_bytes
            .get_mut(self.encoded_len..header_end)
            .ok_or(PacketizationError::InternalInvariant)?
            .copy_from_slice(&message_len.to_le_bytes());
        next_bytes
            .get_mut(header_end..next_len)
            .ok_or(PacketizationError::InternalInvariant)?
            .copy_from_slice(message);

        self.bytes = next_bytes;
        self.encoded_len = next_len;
        self.message_count = next_count;
        if self.oldest_confirmed_timestamp.is_none() {
            self.oldest_confirmed_timestamp = Some(confirmed_timestamp);
        }
        let remaining = MAX_PACKETIZED_PAYLOAD_SIZE.saturating_sub(next_len);
        self.ready = directive == PacketizationDirective::Complete
            || next_count == self.n_max_packet
            || remaining < 2;
        Ok(if self.ready {
            PacketizationState::Ready
        } else {
            PacketizationState::Pending
        })
    }

    /// Completes a non-empty pending batch without adopting another message.
    pub fn complete(&mut self) -> Result<PacketizationState, PacketizationError> {
        if self.message_count == 0 {
            return Err(PacketizationError::Empty);
        }
        self.ready = true;
        Ok(PacketizationState::Ready)
    }

    /// Returns a sendable view only after the batch is complete.
    pub fn batch(&self) -> Option<PacketizedBatch<'_>> {
        if !self.ready {
            return None;
        }
        let payload = self.bytes.get(..self.encoded_len)?;
        Some(PacketizedBatch {
            payload,
            message_count: self.message_count,
            oldest_confirmed_timestamp: self.oldest_confirmed_timestamp?,
        })
    }

    /// Returns the number of application messages currently adopted.
    pub const fn message_count(&self) -> u16 {
        self.message_count
    }

    /// Reports whether no application message is currently retained.
    pub const fn is_empty(&self) -> bool {
        self.message_count == 0
    }

    /// Returns the number of encoded bytes currently retained.
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    /// Returns the configured maximum application-message count.
    pub const fn n_max_packet(&self) -> u16 {
        self.n_max_packet
    }

    /// Returns the CTSPDU captured at first adoption, including while pending.
    pub const fn oldest_confirmed_timestamp(&self) -> Option<u32> {
        self.oldest_confirmed_timestamp
    }

    /// Reports whether the current batch is ready for the SR send path.
    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    /// Securely clears all staged bytes while preserving `NmaxPacket`.
    pub fn clear(&mut self) {
        self.bytes.fill(0);
        self.encoded_len = 0;
        self.message_count = 0;
        self.oldest_confirmed_timestamp = None;
        self.ready = false;
    }

    /// Starts a fresh batch while preserving the validated configuration.
    pub fn reset(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_nmaxpacket_is_rejected_without_clamping() {
        assert!(matches!(
            PacketizationBuffer::try_new(0),
            Err(PacketizationError::InvalidConfiguration)
        ));
        assert!(matches!(
            PacketizationBuffer::try_new(MAX_PACKETIZATION_FACTOR + 1),
            Err(PacketizationError::InvalidConfiguration)
        ));
        assert!(PacketizationBuffer::try_new(1).is_ok());
        assert!(PacketizationBuffer::try_new(MAX_PACKETIZATION_FACTOR).is_ok());
    }

    #[test]
    fn complete_single_message_has_exact_little_endian_length() {
        let mut buffer = PacketizationBuffer::try_new(4).unwrap();
        assert_eq!(
            buffer.stage(b"abc", PacketizationDirective::Complete, 0x1122_3344),
            Ok(PacketizationState::Ready)
        );
        let batch = buffer.batch().unwrap();
        assert_eq!(batch.payload(), &[3, 0, b'a', b'b', b'c']);
        assert_eq!(batch.message_count(), 1);
        assert_eq!(batch.oldest_confirmed_timestamp(), 0x1122_3344);
    }

    #[test]
    fn multiple_messages_preserve_order_and_oldest_ctspdu() {
        let mut buffer = PacketizationBuffer::try_new(3).unwrap();
        assert_eq!(
            buffer.stage(b"abc", PacketizationDirective::MoreDataFollows, 10),
            Ok(PacketizationState::Pending)
        );
        assert_eq!(buffer.oldest_confirmed_timestamp(), Some(10));
        assert_eq!(
            buffer.stage(b"de", PacketizationDirective::Complete, 99),
            Ok(PacketizationState::Ready)
        );
        let batch = buffer.batch().unwrap();
        assert_eq!(batch.payload(), &[3, 0, b'a', b'b', b'c', 2, 0, b'd', b'e']);
        assert_eq!(batch.message_count(), 2);
        assert_eq!(batch.oldest_confirmed_timestamp(), 10);
    }

    #[test]
    fn zero_length_application_message_is_encoded_unambiguously() {
        let mut buffer = PacketizationBuffer::try_new(1).unwrap();
        assert_eq!(
            buffer.stage(&[], PacketizationDirective::Complete, 7),
            Ok(PacketizationState::Ready)
        );
        let batch = buffer.batch().unwrap();
        assert_eq!(batch.payload(), &[0, 0]);
        assert_eq!(batch.message_count(), 1);
    }

    #[test]
    fn exact_256_byte_boundary_is_accepted_and_larger_is_atomic_error() {
        let exact = [0xa5; 254];
        let mut buffer = PacketizationBuffer::try_new(2).unwrap();
        assert_eq!(
            buffer.stage(&exact, PacketizationDirective::MoreDataFollows, 1),
            Ok(PacketizationState::Ready)
        );
        assert_eq!(buffer.encoded_len(), MAX_PACKETIZED_PAYLOAD_SIZE);
        assert_eq!(buffer.batch().unwrap().payload()[0..2], [0xfe, 0x00]);
        assert_eq!(
            buffer.stage(&[], PacketizationDirective::Complete, 2),
            Err(PacketizationError::Full)
        );

        buffer.clear();
        let too_large = [0x5a; 255];
        assert_eq!(
            buffer.stage(&too_large, PacketizationDirective::Complete, 3),
            Err(PacketizationError::TooLarge)
        );
        assert_eq!(buffer.encoded_len(), 0);
        assert_eq!(buffer.message_count(), 0);
        assert_eq!(buffer.oldest_confirmed_timestamp(), None);
    }

    #[test]
    fn aggregate_exact_boundary_uses_multiple_little_endian_lengths() {
        let first = [0x11; 100];
        let second = [0x22; 152];
        let mut buffer = PacketizationBuffer::try_new(2).unwrap();
        assert_eq!(
            buffer.stage(&first, PacketizationDirective::MoreDataFollows, 5),
            Ok(PacketizationState::Pending)
        );
        assert_eq!(
            buffer.stage(&second, PacketizationDirective::MoreDataFollows, 6),
            Ok(PacketizationState::Ready)
        );
        let payload = buffer.batch().unwrap().payload();
        assert_eq!(payload.len(), 256);
        assert_eq!(&payload[0..2], &[100, 0]);
        assert_eq!(&payload[102..104], &[152, 0]);
    }

    #[test]
    fn nmaxpacket_limit_completes_batch_even_when_more_was_indicated() {
        let mut buffer = PacketizationBuffer::try_new(2).unwrap();
        assert_eq!(
            buffer.stage(b"a", PacketizationDirective::MoreDataFollows, 1),
            Ok(PacketizationState::Pending)
        );
        assert_eq!(
            buffer.stage(b"b", PacketizationDirective::MoreDataFollows, 2),
            Ok(PacketizationState::Ready)
        );
        assert_eq!(
            buffer.stage(b"c", PacketizationDirective::Complete, 3),
            Err(PacketizationError::Full)
        );
    }

    #[test]
    fn aggregate_too_large_does_not_mutate_pending_batch() {
        let first = [0x33; 200];
        let second = [0x44; 53];
        let mut buffer = PacketizationBuffer::try_new(3).unwrap();
        buffer
            .stage(&first, PacketizationDirective::MoreDataFollows, 17)
            .unwrap();
        let before_len = buffer.encoded_len();
        let before_count = buffer.message_count();
        assert_eq!(
            buffer.stage(&second, PacketizationDirective::Complete, 18),
            Err(PacketizationError::TooLarge)
        );
        assert_eq!(buffer.encoded_len(), before_len);
        assert_eq!(buffer.message_count(), before_count);
        assert_eq!(buffer.oldest_confirmed_timestamp(), Some(17));
        assert_eq!(buffer.complete(), Ok(PacketizationState::Ready));
        let retained = buffer.batch().unwrap().payload();
        assert_eq!(retained.len(), 202);
        assert_eq!(&retained[..2], &[200, 0]);
        assert!(retained[2..].iter().all(|byte| *byte == 0x33));
    }

    #[test]
    fn clear_and_reset_remove_batch_state_and_allow_reuse() {
        let mut buffer = PacketizationBuffer::try_new(2).unwrap();
        assert_eq!(buffer.complete(), Err(PacketizationError::Empty));
        buffer
            .stage(b"first", PacketizationDirective::Complete, 21)
            .unwrap();
        buffer.clear();
        assert_eq!(buffer.n_max_packet(), 2);
        assert_eq!(buffer.message_count(), 0);
        assert_eq!(buffer.encoded_len(), 0);
        assert_eq!(buffer.oldest_confirmed_timestamp(), None);
        assert!(!buffer.is_ready());
        assert_eq!(buffer.batch(), None);
        assert!(buffer.bytes.iter().all(|byte| *byte == 0));

        buffer
            .stage(b"second", PacketizationDirective::MoreDataFollows, 22)
            .unwrap();
        buffer.reset();
        assert_eq!(buffer.message_count(), 0);
        assert_eq!(buffer.batch(), None);
        assert!(buffer.bytes.iter().all(|byte| *byte == 0));
    }
}
