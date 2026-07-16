//! Exact wire-format tests.

use std::vec;
use std::vec::Vec;

use crate::core::disconnection::{DisconnectionPayload, DisconnectionReason};
use crate::core::error::PacketError;
use crate::core::message_type::PacketType;
use crate::core::pdu::Packet;
use crate::core::safety_code::{SafetyCodeConfig, SafetyCodeMode};

fn packet_with_payload(packet_type: PacketType, payload: &[u8]) -> Packet {
    let mut packet = Packet {
        receiver_id: 0x1122_3344,
        sender_id: 0x5566_7788,
        sequence_number: 100,
        confirmed_sequence_number: 0,
        timestamp: 1_000,
        confirmed_timestamp: if packet_type == PacketType::ConnectionRequest {
            0
        } else {
            900
        },
        packet_type,
        payload: [0u8; 256],
        payload_len: payload.len(),
    };
    packet.payload[..payload.len()].copy_from_slice(payload);
    packet
}

fn connection_payload() -> [u8; 14] {
    let mut payload = [0u8; 14];
    payload[0..4].copy_from_slice(b"0303");
    payload[4..6].copy_from_slice(&16u16.to_le_bytes());
    payload
}

fn unchecked_wire(packet_type: PacketType, payload: &[u8]) -> Vec<u8> {
    let total = Packet::HEADER_SIZE + payload.len();
    let mut wire = vec![0u8; total];
    wire[0..2].copy_from_slice(&u16::try_from(total).unwrap().to_le_bytes());
    wire[2..4].copy_from_slice(&(packet_type as u16).to_le_bytes());
    wire[28..].copy_from_slice(payload);
    wire
}

#[test]
fn test_little_endian_wire_format() {
    let safety = SafetyCodeConfig {
        mode: SafetyCodeMode::Md4Low8,
        md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
    };

    let mut packet = Packet {
        receiver_id: 0x11223344,
        sender_id: 0x55667788,
        sequence_number: 100,
        confirmed_sequence_number: 50,
        timestamp: 1000,
        confirmed_timestamp: 900,
        packet_type: PacketType::Data,
        payload: [0u8; 256],
        payload_len: 4,
    };
    packet.payload[0] = 0x02;
    packet.payload[1] = 0x00;
    packet.payload[2] = 0xCC;
    packet.payload[3] = 0xDD;

    let mut buffer = [0u8; 512];
    let size = packet
        .serialize(&mut buffer, &safety)
        .expect("Serialization failed");

    // Check header fields order and little-endian representation
    assert_eq!(size, 28 + 4 + 8); // Header(28) + Payload(4) + Safety(8) = 40
    assert_eq!(u16::from_le_bytes([buffer[0], buffer[1]]), 40); // message length
    assert_eq!(u16::from_le_bytes([buffer[2], buffer[3]]), 6240); // Data packet type
    assert_eq!(
        u32::from_le_bytes([buffer[4], buffer[5], buffer[6], buffer[7]]),
        0x11223344
    ); // receiver id
    assert_eq!(
        u32::from_le_bytes([buffer[8], buffer[9], buffer[10], buffer[11]]),
        0x55667788
    ); // sender id
    assert_eq!(
        u32::from_le_bytes([buffer[12], buffer[13], buffer[14], buffer[15]]),
        100
    ); // sequence number
    assert_eq!(
        u32::from_le_bytes([buffer[16], buffer[17], buffer[18], buffer[19]]),
        50
    ); // confirmed sequence number
    assert_eq!(
        u32::from_le_bytes([buffer[20], buffer[21], buffer[22], buffer[23]]),
        1000
    ); // timestamp
    assert_eq!(
        u32::from_le_bytes([buffer[24], buffer[25], buffer[26], buffer[27]]),
        900
    ); // confirmed timestamp

    // Check payload
    assert_eq!(buffer[28], 0x02);
    assert_eq!(buffer[29], 0x00);
    assert_eq!(buffer[30], 0xCC);
    assert_eq!(buffer[31], 0xDD);

    // Parse back
    let parsed = Packet::parse(&buffer[..size], &safety).expect("Parse failed");
    assert_eq!(parsed.receiver_id, 0x11223344);
    assert_eq!(parsed.sender_id, 0x55667788);
    assert_eq!(parsed.sequence_number, 100);
    assert_eq!(parsed.payload_len, 4);
    assert_eq!(&parsed.payload[..4], &[0x02, 0x00, 0xCC, 0xDD]);
}

#[test]
fn rejects_trailing_bytes_after_declared_pdu_length() {
    let safety = SafetyCodeConfig {
        mode: SafetyCodeMode::None,
        md4_initial_value: [0; 16],
    };
    let packet = packet_with_payload(PacketType::Heartbeat, &[]);
    let mut wire = [0u8; 64];
    let size = packet.serialize(&mut wire, &safety).unwrap();

    assert!(matches!(
        Packet::parse(&wire[..size + 1], &safety),
        Err(PacketError::InvalidLength)
    ));
}

#[test]
fn rejects_wrong_fixed_pdu_payload_lengths() {
    let safety = SafetyCodeConfig {
        mode: SafetyCodeMode::None,
        md4_initial_value: [0; 16],
    };
    let cases = [
        (PacketType::ConnectionRequest, vec![0u8; 13]),
        (PacketType::ConnectionResponse, vec![0u8; 15]),
        (PacketType::RetransmissionRequest, vec![0u8; 1]),
        (PacketType::RetransmissionResponse, vec![0u8; 1]),
        (PacketType::Heartbeat, vec![0u8; 1]),
        (PacketType::DisconnectionRequest, vec![0u8; 3]),
    ];

    for (packet_type, payload) in cases {
        let wire = unchecked_wire(packet_type, &payload);
        assert!(
            matches!(
                Packet::parse(&wire, &safety),
                Err(PacketError::InvalidLength)
            ),
            "{packet_type:?} accepted an invalid fixed payload length"
        );

        let packet = packet_with_payload(packet_type, &payload);
        let mut output = [0u8; 512];
        assert_eq!(
            packet.serialize(&mut output, &safety),
            Err(PacketError::InvalidLength),
            "{packet_type:?} serialized an invalid fixed payload length"
        );
    }
}

#[test]
fn validates_connection_version_window_and_reserved_bytes() {
    let safety = SafetyCodeConfig {
        mode: SafetyCodeMode::None,
        md4_initial_value: [0; 16],
    };

    let mut bad_version = connection_payload();
    bad_version[0..4].copy_from_slice(b"0301");
    assert!(
        Packet::parse(
            &unchecked_wire(PacketType::ConnectionRequest, &bad_version),
            &safety
        )
        .is_err()
    );

    let mut zero_window = connection_payload();
    zero_window[4..6].copy_from_slice(&0u16.to_le_bytes());
    assert!(
        Packet::parse(
            &unchecked_wire(PacketType::ConnectionRequest, &zero_window),
            &safety
        )
        .is_err()
    );

    let mut nonzero_reserved = connection_payload();
    nonzero_reserved[6] = 1;
    assert!(
        Packet::parse(
            &unchecked_wire(PacketType::ConnectionRequest, &nonzero_reserved),
            &safety
        )
        .is_err()
    );

    let mut nonzero_confirmed_timestamp =
        unchecked_wire(PacketType::ConnectionRequest, &connection_payload());
    nonzero_confirmed_timestamp[24..28].copy_from_slice(&1u32.to_le_bytes());
    assert!(Packet::parse(&nonzero_confirmed_timestamp, &safety).is_err());
}

#[test]
fn validates_data_packetization_and_disconnect_reason() {
    let safety = SafetyCodeConfig {
        mode: SafetyCodeMode::None,
        md4_initial_value: [0; 16],
    };

    let truncated_message = unchecked_wire(PacketType::Data, &[5, 0, 1]);
    assert!(matches!(
        Packet::parse(&truncated_message, &safety),
        Err(PacketError::InvalidLength)
    ));

    let reason_one = unchecked_wire(PacketType::DisconnectionRequest, &[0, 0, 1, 0]);
    assert!(Packet::parse(&reason_one, &safety).is_err());
}

#[test]
fn zero_length_application_message_is_explicit_but_zero_message_data_is_rejected() {
    let safety = SafetyCodeConfig {
        mode: SafetyCodeMode::None,
        md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
    };
    let one_empty_message = packet_with_payload(PacketType::Data, &[0, 0]);
    let mut wire = [0u8; 64];
    let size = one_empty_message.serialize(&mut wire, &safety).unwrap();
    assert_eq!(Packet::parse(&wire[..size], &safety), Ok(one_empty_message));

    let no_messages = packet_with_payload(PacketType::Data, &[]);
    assert_eq!(
        no_messages.serialize(&mut wire, &safety),
        Err(PacketError::InvalidLength)
    );
}

#[test]
fn fixed_pdu_known_frames_have_exact_lengths() {
    let safety = SafetyCodeConfig {
        mode: SafetyCodeMode::None,
        md4_initial_value: [0; 16],
    };
    let connection = connection_payload();
    let cases: [(PacketType, &[u8], usize); 8] = [
        (PacketType::ConnectionRequest, &connection, 42),
        (PacketType::ConnectionResponse, &connection, 42),
        (PacketType::RetransmissionRequest, &[], 28),
        (PacketType::RetransmissionResponse, &[], 28),
        (PacketType::DisconnectionRequest, &[0, 0, 0, 0], 32),
        (PacketType::Heartbeat, &[], 28),
        (PacketType::Data, &[1, 0, 0xAA], 31),
        (PacketType::RetransmittedData, &[1, 0, 0xAA], 31),
    ];

    for (packet_type, payload, expected_len) in cases {
        let packet = packet_with_payload(packet_type, payload);
        let mut wire = [0u8; 512];
        let size = packet.serialize(&mut wire, &safety).unwrap();
        assert_eq!(size, expected_len, "wrong length for {packet_type:?}");
        assert_eq!(u16::from_le_bytes([wire[0], wire[1]]) as usize, size);
        assert_eq!(u16::from_le_bytes([wire[2], wire[3]]), packet_type as u16);
        let mut expected = vec![0u8; expected_len];
        expected[0..2].copy_from_slice(&(expected_len as u16).to_le_bytes());
        expected[2..4].copy_from_slice(&(packet_type as u16).to_le_bytes());
        expected[4..8].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        expected[8..12].copy_from_slice(&0x5566_7788u32.to_le_bytes());
        expected[12..16].copy_from_slice(&100u32.to_le_bytes());
        expected[16..20].copy_from_slice(&0u32.to_le_bytes());
        expected[20..24].copy_from_slice(&1_000u32.to_le_bytes());
        let confirmed_timestamp = if packet_type == PacketType::ConnectionRequest {
            0u32
        } else {
            900u32
        };
        expected[24..28].copy_from_slice(&confirmed_timestamp.to_le_bytes());
        expected[28..].copy_from_slice(payload);
        assert_eq!(&wire[..size], expected.as_slice());
        assert!(Packet::parse(&wire[..size], &safety).is_ok());
    }
}

#[test]
fn every_pdu_type_has_exact_length_and_safety_attachment_in_every_public_mode() {
    let connection = connection_payload();
    let disconnect = [0u8; 4];
    let data = [1u8, 0, 0xaa];
    let cases: [(PacketType, &[u8]); 8] = [
        (PacketType::ConnectionRequest, &connection),
        (PacketType::ConnectionResponse, &connection),
        (PacketType::RetransmissionRequest, &[]),
        (PacketType::RetransmissionResponse, &[]),
        (PacketType::DisconnectionRequest, &disconnect),
        (PacketType::Heartbeat, &[]),
        (PacketType::Data, &data),
        (PacketType::RetransmittedData, &data),
    ];
    let modes = [
        SafetyCodeMode::None,
        SafetyCodeMode::Md4Low8,
        SafetyCodeMode::Md4Full16,
    ];

    for mode in modes {
        let safety = SafetyCodeConfig {
            mode,
            md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
        };
        for (packet_type, payload) in cases {
            let packet = packet_with_payload(packet_type, payload);
            let mut wire = [0u8; 512];
            let size = packet.serialize(&mut wire, &safety).unwrap();
            assert_eq!(size, Packet::HEADER_SIZE + payload.len() + safety.len());
            assert_eq!(usize::from(u16::from_le_bytes([wire[0], wire[1]])), size);
            let protected_end = size - safety.len();
            let expected_code = safety.calculate(&wire[..protected_end]);
            assert_eq!(
                &wire[protected_end..size],
                &expected_code[..safety.len()],
                "wrong attachment for {packet_type:?} in {mode:?}",
            );
            assert_eq!(Packet::parse(&wire[..size], &safety), Ok(packet));
        }
    }
}

#[test]
fn supported_disconnect_reasons_round_trip_and_reason_one_is_rejected() {
    let reasons: [(DisconnectionReason, u16); 8] = [
        (DisconnectionReason::UserRequest, 0),
        (DisconnectionReason::UnexpectedMessageType, 2),
        (DisconnectionReason::ConnectionSetupSequenceError, 3),
        (DisconnectionReason::IncomingTimeout, 4),
        (DisconnectionReason::ServiceNotAllowed, 5),
        (DisconnectionReason::ProtocolVersionError, 6),
        (DisconnectionReason::RetransmissionDataUnavailable, 7),
        (DisconnectionReason::ProtocolSequenceError, 8),
    ];

    for (reason, wire_value) in reasons {
        let payload = DisconnectionPayload {
            detailed_reason: 0x1234,
            reason,
        };
        let encoded = payload.encode();
        assert_eq!(&encoded[0..2], &0x1234u16.to_le_bytes());
        assert_eq!(&encoded[2..4], &wire_value.to_le_bytes());
        assert_eq!(DisconnectionPayload::decode(&encoded), Ok(payload));
    }

    assert_eq!(
        DisconnectionReason::from_wire(1),
        Err(PacketError::InvalidDisconnectionReason)
    );
    assert_eq!(
        DisconnectionReason::from_wire(9),
        Err(PacketError::InvalidDisconnectionReason)
    );
}

#[test]
fn test_no_panic_parsing() {
    let safety = SafetyCodeConfig::default();

    // 1. Short buffer
    let mut short_buf = [0u8; 10];
    short_buf[0..2].copy_from_slice(&40u16.to_le_bytes());
    let res = Packet::parse(&short_buf, &safety);
    assert!(matches!(res, Err(PacketError::BufferTooSmall)));

    // 2. An undefined type with an invalid attachment fails the earlier DIN
    // safety-code check. The separately protected undefined-type case is
    // asserted by `safety_code_is_checked_before_an_undefined_message_type`.
    let mut bad_type_buf = [0u8; 40];
    bad_type_buf[0] = 40; // Length
    bad_type_buf[2] = 0x99; // Invalid type (e.g. 0x9999)
    bad_type_buf[3] = 0x99;
    let res = Packet::parse(&bad_type_buf, &safety);
    assert!(matches!(res, Err(PacketError::ChecksumMismatch)));

    // 3. Wrong length field
    let mut wrong_len_buf = [0u8; 40];
    wrong_len_buf[0] = 10; // Length too small for header + safety
    wrong_len_buf[2] = 0x58; // Data type (6240 = 0x1860)
    wrong_len_buf[3] = 0x18;
    let res = Packet::parse(&wrong_len_buf, &safety);
    assert!(matches!(res, Err(PacketError::InvalidLength)));

    // 4. Checksum mismatch
    let mut bad_checksum_buf = [0u8; 40];
    bad_checksum_buf[0] = 40;
    bad_checksum_buf[2] = 0x60; // Data type (6240 = 0x1860)
    bad_checksum_buf[3] = 0x18;
    // Safety code at end remains 0, which should mismatch calculated MD4
    let res = Packet::parse(&bad_checksum_buf, &safety);
    assert!(matches!(res, Err(PacketError::ChecksumMismatch)));
}

#[test]
fn safety_code_is_checked_before_an_undefined_message_type() {
    let safety = SafetyCodeConfig {
        mode: SafetyCodeMode::Md4Low8,
        md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
    };
    let packet = packet_with_payload(PacketType::Data, &[1, 0, 0xaa]);
    let mut wire = [0u8; 64];
    let size = packet.serialize(&mut wire, &safety).unwrap();

    wire[2..4].copy_from_slice(&6299u16.to_le_bytes());
    assert_eq!(
        Packet::parse(&wire[..size], &safety),
        Err(PacketError::ChecksumMismatch)
    );

    let code = safety.calculate(&wire[..size - safety.len()]);
    wire[size - safety.len()..size].copy_from_slice(&code[..safety.len()]);
    assert_eq!(
        Packet::parse(&wire[..size], &safety),
        Err(PacketError::InvalidType)
    );
}

#[test]
fn protocol_parser_checks_address_before_message_type() {
    let safety = SafetyCodeConfig {
        mode: SafetyCodeMode::Md4Low8,
        md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
    };
    let packet = packet_with_payload(PacketType::Data, &[1, 0, 0xaa]);
    let mut wire = [0u8; 64];
    let size = packet.serialize(&mut wire, &safety).unwrap();
    wire[2..4].copy_from_slice(&6299u16.to_le_bytes());
    wire[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    let code = safety.calculate(&wire[..size - safety.len()]);
    wire[size - safety.len()..size].copy_from_slice(&code[..safety.len()]);

    assert_eq!(
        Packet::parse_for_protocol(&wire[..size], &safety, packet.receiver_id, packet.sender_id,),
        Err(PacketError::InvalidAddress)
    );

    wire[4..8].copy_from_slice(&packet.receiver_id.to_le_bytes());
    let code = safety.calculate(&wire[..size - safety.len()]);
    wire[size - safety.len()..size].copy_from_slice(&code[..safety.len()]);
    assert_eq!(
        Packet::parse_for_protocol(&wire[..size], &safety, packet.receiver_id, packet.sender_id,),
        Err(PacketError::InvalidType)
    );
}

#[test]
fn deterministic_randomized_parser_inputs_never_panic() {
    let modes = [
        SafetyCodeMode::None,
        SafetyCodeMode::Md4Low8,
        SafetyCodeMode::Md4Full16,
    ];
    let mut seed = 0x8f31_2003_0300_0001u64;
    let mut input = [0u8; 520];
    let mut completed = 0usize;

    for case in 0..4_096usize {
        for byte in &mut input {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (seed >> 32) as u8;
        }
        let length = ((seed as usize) % input.len()).max(case % 2);
        let safety = SafetyCodeConfig {
            mode: modes[case % modes.len()],
            md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
        };
        let _result = Packet::parse(&input[..length], &safety);
        completed = completed.saturating_add(1);
    }

    assert_eq!(completed, 4_096);
}
