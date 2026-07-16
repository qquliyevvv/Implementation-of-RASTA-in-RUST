//! Sequencing and confirmation handling for the Safety and Retransmission layer.
//
// Sequence numbers are 32-bit unsigned integers. They can naturally overflow and
// wrap around to 0. We use wrapping operations (wrapping_add, wrapping_sub) to
// handle wrap-around safely and avoid runtime panics, as required in safe,
// robust protocol implementations.
//
// Modular distance is used to determine if a sequence number is "ahead" of another
// (distance < 2^31) or "behind" (distance >= 2^31), which represents duplicate or old
// packets.

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// Result of checking an incoming PDU sequence number.
pub enum SequenceResult {
    /// The expected sequence number was received and accepted.
    Ok,
    /// A later sequence was received; the field is the first missing number.
    Gap(u32),
    /// The sequence is older than the next expected number.
    Duplicate,
}

/// Allocation-free generator for a new initial sequence number on every session.
///
/// `project_seed` is the externally supplied, unpredictable project seed.  The
/// first generated value is that seed so existing deployments retain their
/// configured first-session sequence number.  Later values follow a full-period
/// 32-bit linear congruential sequence: every `u32` occurs exactly once before
/// the sequence repeats, including when the seed is zero.
///
/// This type expands a seed; it is not an entropy source.  The application must
/// provide an unpredictable seed appropriate for its project and threat model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSequenceGenerator {
    state: u32,
    first_session: bool,
}

impl SessionSequenceGenerator {
    // These Numerical Recipes parameters meet the Hull-Dobell conditions for
    // a period of 2^32: the increment is odd and the multiplier is 1 modulo 4.
    const MULTIPLIER: u32 = 1_664_525;
    const INCREMENT: u32 = 1_013_904_223;

    /// Creates a generator from an externally supplied unpredictable seed.
    pub const fn new(project_seed: u32) -> Self {
        Self {
            state: project_seed,
            first_session: true,
        }
    }

    /// Returns the initial transmit sequence number for the next session.
    ///
    /// The first call returns the project seed.  Each later call advances the
    /// full-period recurrence with explicit wrapping arithmetic.
    pub fn next_initial(&mut self) -> u32 {
        if self.first_session {
            self.first_session = false;
        } else {
            self.state = self
                .state
                .wrapping_mul(Self::MULTIPLIER)
                .wrapping_add(Self::INCREMENT);
        }
        self.state
    }
}

#[derive(Clone, Copy)]
/// Wrapping 32-bit transmit and receive sequence tracker.
///
/// Comparisons use the half-range rule, requiring relevant sequence distances
/// to remain below `2^31`.
pub struct SequenceHandler {
    initial_tx: u32,
    current_tx: u32,
    current_rx: u32,
    rx_initialized: bool,
}

impl Default for SequenceHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl SequenceHandler {
    /// Creates a handler whose first transmit and receive sequence is zero.
    pub fn new() -> Self {
        SequenceHandler {
            initial_tx: 0,
            current_tx: 0,
            current_rx: 0,
            rx_initialized: false,
        }
    }

    /// Creates a handler with `initial` as its first transmit sequence.
    pub fn with_initial_tx(initial: u32) -> Self {
        SequenceHandler {
            initial_tx: initial,
            current_tx: initial,
            current_rx: 0,
            rx_initialized: false,
        }
    }

    /// Returns the current transmit sequence and advances it with wrapping addition.
    pub fn next_tx(&mut self) -> u32 {
        let seq = self.current_tx;
        self.commit_tx();
        seq
    }

    /// Returns the sequence number reserved for the next outgoing PDU.
    pub fn peek_tx(&self) -> u32 {
        self.current_tx
    }

    /// Advances the transmit sequence without returning the prior value.
    pub fn commit_tx(&mut self) {
        self.current_tx = self.current_tx.wrapping_add(1);
    }

    /// Validates the received sequence number. If it is exactly the expected sequence,
    /// it advances the expected sequence number using wrapping addition.
    /// If there is a gap (received sequence is greater than expected under wrapping subtraction),
    /// it returns a Gap. Otherwise, it returns Duplicate.
    pub fn validate_rx(&mut self, received_seq: u32) -> SequenceResult {
        if received_seq == self.current_rx {
            self.current_rx = self.current_rx.wrapping_add(1);
            self.rx_initialized = true;
            SequenceResult::Ok
        } else if received_seq.wrapping_sub(self.current_rx) < 0x8000_0000 {
            // received_seq > current_rx (modulo 2^32): a packet sequence gap is detected.
            // We return a Gap with the sequence number we expected to receive.
            SequenceResult::Gap(self.current_rx)
        } else {
            // received_seq < current_rx (modulo 2^32): this is a duplicate or out-of-order old packet.
            SequenceResult::Duplicate
        }
    }

    /// Resets/initializes the receive sequence number to packet's sequence number + 1.
    pub fn accept_initial_rx(&mut self, received_seq: u32) {
        self.current_rx = received_seq.wrapping_add(1);
        self.rx_initialized = true;
    }

    /// Checks whether `received_seq` is at most `10 * n_send_max` ahead.
    ///
    /// The comparison is modular and enforces the protocol's plausibility
    /// window before accepting or requesting retransmission.
    pub fn validate_range(&self, received_seq: u32, n_send_max: u16) -> bool {
        let max_distance = (n_send_max as u32).saturating_mul(10);
        received_seq.wrapping_sub(self.current_rx) <= max_distance
    }

    /// Returns the next receive sequence number required for in-order delivery.
    pub fn expected_rx(&self) -> u32 {
        self.current_rx
    }

    /// Returns the last accepted sequence, or zero before receive initialization.
    pub fn confirmed_seq(&self) -> u32 {
        self.last_received_seq().unwrap_or(0)
    }

    /// Returns the last accepted receive sequence, if receive state is initialized.
    pub fn last_received_seq(&self) -> Option<u32> {
        if self.rx_initialized {
            Some(self.current_rx.wrapping_sub(1))
        } else {
            None
        }
    }

    /// Returns the next outgoing sequence number without modifying state.
    pub fn next_tx_value(&self) -> u32 {
        self.current_tx
    }

    /// Restores the configured initial transmit value and clears receive state.
    pub fn reset(&mut self) {
        self.current_tx = self.initial_tx;
        self.current_rx = 0;
        self.rx_initialized = false;
    }

    /// Starts a new session at `initial` and clears all receive state.
    ///
    /// A later [`Self::reset`] returns to this newly installed session value,
    /// not to the value passed to the original constructor.
    pub fn reset_with_initial(&mut self, initial: u32) {
        self.initial_tx = initial;
        self.reset();
    }

    /// Returns the confirmation basis immediately preceding this session's SNT.
    ///
    /// This is the CSR value used before any PDU in the session is confirmed.
    pub fn initial_tx_confirmation_basis(&self) -> u32 {
        self.initial_tx.wrapping_sub(1)
    }
}

#[cfg(test)]
mod session_sequence_tests {
    use super::{SequenceHandler, SessionSequenceGenerator};

    #[test]
    fn first_session_preserves_project_seed() {
        let mut generator = SessionSequenceGenerator::new(0xA5C3_197E);

        assert_eq!(generator.next_initial(), 0xA5C3_197E);
    }

    #[test]
    fn successive_sessions_differ_over_a_meaningful_sample() {
        let mut generator = SessionSequenceGenerator::new(0x1357_9BDF);
        let first = generator.next_initial();
        let mut previous = first;

        for _ in 0..65_536 {
            let next = generator.next_initial();
            assert_ne!(next, previous);
            assert_ne!(next, first);
            previous = next;
        }
    }

    #[test]
    fn zero_seed_is_not_a_fixed_point() {
        let mut generator = SessionSequenceGenerator::new(0);

        assert_eq!(generator.next_initial(), 0);
        assert_eq!(generator.next_initial(), 1_013_904_223);
        assert_ne!(generator.next_initial(), 1_013_904_223);
    }

    #[test]
    fn generator_uses_the_full_u32_domain_and_wraps_safely() {
        let mut generator = SessionSequenceGenerator::new(u32::MAX);

        assert_eq!(generator.next_initial(), u32::MAX);
        assert_eq!(generator.next_initial(), 1_012_239_698);
    }

    #[test]
    fn reset_with_initial_atomically_updates_tx_rx_and_csr_basis() {
        let mut handler = SequenceHandler::with_initial_tx(7);
        assert_eq!(handler.initial_tx_confirmation_basis(), 6);
        assert_eq!(handler.next_tx(), 7);
        handler.accept_initial_rx(99);

        handler.reset_with_initial(0);

        assert_eq!(handler.peek_tx(), 0);
        assert_eq!(handler.expected_rx(), 0);
        assert_eq!(handler.last_received_seq(), None);
        assert_eq!(handler.initial_tx_confirmation_basis(), u32::MAX);

        assert_eq!(handler.next_tx(), 0);
        handler.reset();
        assert_eq!(handler.peek_tx(), 0);
    }
}
