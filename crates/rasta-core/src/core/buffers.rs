//! Fixed-size, constant-memory buffer structures for RaSTA.
//
// These data structures avoid runtime allocation and panics, making them
// suitable for high-integrity, real-time safety critical applications.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Failure reported by a fixed-capacity application receive queue operation.
pub enum BufferError {
    /// No free queue slot remains.
    Full,
    /// No queued payload is available.
    Empty,
    /// The payload exceeds [`AppRxQueue::MAX_PAYLOAD_SIZE`].
    PayloadTooLarge,
    /// The caller's output slice cannot hold the oldest queued payload.
    OutputTooSmall,
    /// An internal ring index violated the queue invariant.
    InternalIndexError,
}

/// FIFO receive queue with eight fixed 256-byte payload slots.
///
/// The queue performs no allocation. A failed dequeue caused by a short output
/// buffer leaves the oldest payload queued. The value is copyable so a batch
/// can be assembled in a fixed-size snapshot and committed atomically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppRxQueue {
    buffer: [[u8; 256]; 8],
    len: [usize; 8],
    head: usize,
    tail: usize,
    count: usize,
}

impl Default for AppRxQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl AppRxQueue {
    /// Maximum number of application payloads retained at once.
    pub const CAPACITY: usize = 8;
    /// Maximum byte length of one retained application payload.
    pub const MAX_PAYLOAD_SIZE: usize = 256;

    /// Creates an empty queue.
    pub fn new() -> Self {
        Self {
            buffer: [[0u8; 256]; 8],
            len: [0usize; 8],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    /// Returns `true` when no payload is queued.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns `true` when all fixed slots are occupied.
    pub fn is_full(&self) -> bool {
        self.count == Self::CAPACITY
    }

    /// Appends one payload to the FIFO.
    ///
    /// Returns [`BufferError::Full`] when all slots are occupied,
    /// [`BufferError::PayloadTooLarge`] for more than 256 bytes, or
    /// [`BufferError::InternalIndexError`] if the ring invariant is broken.
    pub fn enqueue(&mut self, data: &[u8]) -> Result<(), BufferError> {
        if self.is_full() {
            return Err(BufferError::Full);
        }
        let data_len = data.len();
        if data_len > Self::MAX_PAYLOAD_SIZE {
            return Err(BufferError::PayloadTooLarge);
        }

        let slot = self
            .buffer
            .get_mut(self.tail)
            .ok_or(BufferError::InternalIndexError)?;
        let slot_len = self
            .len
            .get_mut(self.tail)
            .ok_or(BufferError::InternalIndexError)?;
        let dest = slot
            .get_mut(..data_len)
            .ok_or(BufferError::InternalIndexError)?;

        dest.copy_from_slice(data);
        *slot_len = data_len;
        self.tail = (self.tail + 1) % Self::CAPACITY;
        self.count += 1;
        Ok(())
    }

    /// Atomically appends every payload in one parsed packetized SR Data PDU.
    ///
    /// `messages` is only a borrowed slice of borrowed messages; this method
    /// performs no allocation. It validates the ring, applies all enqueues to a
    /// fixed-size queue snapshot, and commits that snapshot only when every
    /// message succeeds. Consequently [`BufferError::Full`],
    /// [`BufferError::PayloadTooLarge`], and
    /// [`BufferError::InternalIndexError`] leave the queue byte-for-byte and
    /// state-for-state unchanged.
    pub fn enqueue_batch(&mut self, messages: &[&[u8]]) -> Result<(), BufferError> {
        self.validate_invariant()?;

        let mut next = *self;
        for message in messages {
            next.enqueue(message)?;
        }
        *self = next;
        Ok(())
    }

    /// Copies and removes the oldest payload.
    ///
    /// On success, returns the number of bytes written to `output`. Returns
    /// [`BufferError::Empty`] if no payload exists and
    /// [`BufferError::OutputTooSmall`] without removing the payload if the
    /// destination is too short.
    pub fn dequeue(&mut self, output: &mut [u8]) -> Result<usize, BufferError> {
        if self.is_empty() {
            return Err(BufferError::Empty);
        }

        let &payload_len = self
            .len
            .get(self.head)
            .ok_or(BufferError::InternalIndexError)?;
        if output.len() < payload_len {
            return Err(BufferError::OutputTooSmall);
        }

        let slot = self
            .buffer
            .get(self.head)
            .ok_or(BufferError::InternalIndexError)?;
        let src = slot
            .get(..payload_len)
            .ok_or(BufferError::InternalIndexError)?;
        let dest = output
            .get_mut(..payload_len)
            .ok_or(BufferError::InternalIndexError)?;

        dest.copy_from_slice(src);
        self.head = (self.head + 1) % Self::CAPACITY;
        self.count -= 1;
        Ok(payload_len)
    }

    /// Returns the number of queued payloads.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Returns the number of free payload slots.
    pub fn remaining_capacity(&self) -> usize {
        Self::CAPACITY.saturating_sub(self.count)
    }

    /// Removes all queued payloads and restores the initial ring indices.
    pub fn clear(&mut self) {
        self.len.fill(0);
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }

    fn validate_invariant(&self) -> Result<(), BufferError> {
        if self.head >= Self::CAPACITY
            || self.tail >= Self::CAPACITY
            || self.count > Self::CAPACITY
            || self
                .len
                .iter()
                .any(|payload_len| *payload_len > Self::MAX_PAYLOAD_SIZE)
        {
            return Err(BufferError::InternalIndexError);
        }

        let expected_tail = self
            .head
            .checked_add(self.count)
            .ok_or(BufferError::InternalIndexError)?
            % Self::CAPACITY;
        if expected_tail != self.tail {
            return Err(BufferError::InternalIndexError);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_buffer_flow() {
        let mut queue = AppRxQueue::new();
        assert!(queue.is_empty());
        assert_eq!(queue.count(), 0);

        // Enqueue until full
        for i in 0..8 {
            let data = [i as u8; 10];
            assert_eq!(queue.enqueue(&data), Ok(()));
        }
        assert!(queue.is_full());
        assert_eq!(queue.count(), 8);

        // Enqueueing to full queue should fail
        assert_eq!(queue.enqueue(&[1, 2, 3]), Err(BufferError::Full));

        // Dequeue one
        let mut out = [0u8; 20];
        let len = queue.dequeue(&mut out).unwrap();
        assert_eq!(len, 10);
        assert_eq!(&out[..10], &[0; 10]);
        assert_eq!(queue.count(), 7);

        // Dequeue with too small output buffer should fail
        let mut small_out = [0u8; 5];
        assert_eq!(
            queue.dequeue(&mut small_out),
            Err(BufferError::OutputTooSmall)
        );

        // Empty the queue
        for i in 1..8 {
            let len = queue.dequeue(&mut out).unwrap();
            assert_eq!(len, 10);
            assert_eq!(&out[..10], &[i as u8; 10]);
        }
        assert!(queue.is_empty());

        // Dequeueing empty queue should fail
        assert_eq!(queue.dequeue(&mut out), Err(BufferError::Empty));

        // Enqueue too large payload should fail
        let large_data = [0u8; 257];
        assert_eq!(
            queue.enqueue(&large_data),
            Err(BufferError::PayloadTooLarge)
        );
    }

    #[test]
    fn batch_enqueue_commits_multiple_messages_in_fifo_order() {
        let mut queue = AppRxQueue::new();
        let messages: [&[u8]; 3] = [b"alpha", b"", b"omega"];

        assert_eq!(queue.enqueue_batch(&messages), Ok(()));
        assert_eq!(queue.count(), 3);

        let mut output = [0u8; AppRxQueue::MAX_PAYLOAD_SIZE];
        let first_len = queue.dequeue(&mut output).unwrap();
        assert_eq!(output.get(..first_len), Some(b"alpha".as_slice()));
        let second_len = queue.dequeue(&mut output).unwrap();
        assert_eq!(output.get(..second_len), Some(b"".as_slice()));
        let third_len = queue.dequeue(&mut output).unwrap();
        assert_eq!(output.get(..third_len), Some(b"omega".as_slice()));
        assert!(queue.is_empty());
    }

    #[test]
    fn batch_capacity_failure_has_zero_partial_commit() {
        let mut queue = AppRxQueue::new();
        for value in 0u8..7 {
            assert_eq!(queue.enqueue(&[value]), Ok(()));
        }
        let before = queue;
        let messages: [&[u8]; 2] = [b"fits", b"would overflow"];

        assert_eq!(queue.enqueue_batch(&messages), Err(BufferError::Full));
        assert_eq!(queue, before);
    }

    #[test]
    fn batch_payload_failure_rolls_back_earlier_messages() {
        let mut queue = AppRxQueue::new();
        assert_eq!(queue.enqueue(b"already queued"), Ok(()));
        let before = queue;
        let oversized = [0xA5; AppRxQueue::MAX_PAYLOAD_SIZE + 1];
        let messages: [&[u8]; 3] = [b"valid first", &oversized, b"never reached"];

        assert_eq!(
            queue.enqueue_batch(&messages),
            Err(BufferError::PayloadTooLarge)
        );
        assert_eq!(queue, before);
    }

    #[test]
    fn batch_internal_invariant_failure_has_zero_partial_commit() {
        let mut queue = AppRxQueue::new();
        assert_eq!(queue.enqueue(b"retained"), Ok(()));
        queue.tail = AppRxQueue::CAPACITY;
        let before = queue;
        let messages: [&[u8]; 1] = [b"must not be written"];

        assert_eq!(
            queue.enqueue_batch(&messages),
            Err(BufferError::InternalIndexError)
        );
        assert_eq!(queue, before);
    }
}
