//! Sequence arithmetic tests.

use crate::core::sequence::{SequenceHandler, SequenceResult};

#[test]
fn test_sequence_number_basic() {
    let mut sh = SequenceHandler::new();
    assert_eq!(sh.next_tx(), 0);
    assert_eq!(sh.next_tx(), 1);

    // Initial RX is 0
    assert_eq!(sh.expected_rx(), 0);
    assert_eq!(sh.validate_rx(0), SequenceResult::Ok);
    assert_eq!(sh.expected_rx(), 1);

    // Duplicate RX
    assert_eq!(sh.validate_rx(0), SequenceResult::Duplicate);

    // Gap RX
    assert_eq!(sh.validate_rx(3), SequenceResult::Gap(1));
}

#[test]
fn test_sequence_number_wrap_around() {
    // Initial Tx at maximum value minus one
    let mut sh = SequenceHandler::with_initial_tx(0xFFFF_FFFE);
    assert_eq!(sh.next_tx(), 0xFFFF_FFFE);
    assert_eq!(sh.next_tx(), 0xFFFF_FFFF);
    assert_eq!(sh.next_tx(), 0); // Wraps to 0 without panic

    // Initial Rx wrap around
    sh.accept_initial_rx(0xFFFF_FFFF);
    assert_eq!(sh.expected_rx(), 0); // Expected is 0xFFFF_FFFF + 1 = 0

    assert_eq!(sh.validate_rx(0), SequenceResult::Ok);
    assert_eq!(sh.expected_rx(), 1);

    // Check wrapping comparison (distance checks)
    // 0xFFFFFFFF compared to current_rx=1 (which is behind)
    assert_eq!(sh.validate_rx(0xFFFF_FFFF), SequenceResult::Duplicate);

    // 0x00000005 compared to current_rx=1 (which is ahead: distance 4)
    assert_eq!(sh.validate_rx(5), SequenceResult::Gap(1));
}

#[test]
fn test_sequence_range_validation() {
    let mut sh = SequenceHandler::new();
    sh.accept_initial_rx(100); // Rx expectation set to 101

    // Within range
    assert!(sh.validate_range(120, 10)); // max distance = 100
    assert!(sh.validate_range(201, 10)); // exactly 100 distance

    // Outside range
    assert!(!sh.validate_range(202, 10)); // 101 distance is greater than 100
}
