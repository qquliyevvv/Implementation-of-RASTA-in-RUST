use crate::core::config::{RastaConfig, RedundancyConfig};
use crate::core::error::TimeSupervisionError;
use crate::core::message_type::PacketType;
use crate::core::pdu::Packet;
use crate::core::retransmission::RetransmissionBuffer;
use crate::core::safety_code::SafetyCodeConfig;
use crate::core::state_machine::RastaState;
use crate::core::{RastaConnection, RedundancyLayer, TimeSupervisor};
use rasta_platform::{Clock, Timer, Transport, TransportError};
use std::cell::RefCell;
use std::rc::Rc;
use std::vec::Vec;

struct MockClock {
    time: u32,
}
impl Clock for MockClock {
    fn now_ms(&self) -> u32 {
        self.time
    }
}

struct MockTimer {
    end_time: u32,
    running: bool,
}
impl Timer for MockTimer {
    fn start(&mut self, duration_ms: u32) {
        self.end_time = duration_ms;
        self.running = true;
    }
    fn expired(&self) -> bool {
        self.running
    }
    fn stop(&mut self) {
        self.running = false;
    }
}

#[derive(Clone, Copy)]
struct SimpleMockTransport {
    receive_data: [u8; 512],
    receive_len: usize,
    sent: [u8; 512],
    sent_len: usize,
}

struct FailingTransport;

impl Transport for FailingTransport {
    fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::SendFailed)
    }

    fn receive(&mut self, _buffer: &mut [u8]) -> Result<usize, TransportError> {
        Ok(0)
    }
}

struct ReceiveFailTransport;

impl Transport for ReceiveFailTransport {
    fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
        Ok(())
    }

    fn receive(&mut self, _buffer: &mut [u8]) -> Result<usize, TransportError> {
        Err(TransportError::ReceiveFailed)
    }
}

struct ToggleTransportState {
    fail_send: bool,
    sent: Vec<Vec<u8>>,
}

struct ToggleTransport {
    state: Rc<RefCell<ToggleTransportState>>,
}

impl Transport for ToggleTransport {
    fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        let mut state = self.state.borrow_mut();
        if state.fail_send {
            Err(TransportError::SendFailed)
        } else {
            state.sent.push(data.to_vec());
            Ok(())
        }
    }

    fn receive(&mut self, _buffer: &mut [u8]) -> Result<usize, TransportError> {
        Ok(0)
    }
}

impl SimpleMockTransport {
    fn empty() -> Self {
        Self {
            receive_data: [0; 512],
            receive_len: 0,
            sent: [0; 512],
            sent_len: 0,
        }
    }

    fn with_receive(data: &[u8]) -> Self {
        let mut transport = Self::empty();
        transport.receive_data[..data.len()].copy_from_slice(data);
        transport.receive_len = data.len();
        transport
    }
}

impl Transport for SimpleMockTransport {
    fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        if data.len() > self.sent.len() {
            return Err(TransportError::BufferTooSmall);
        }
        self.sent[..data.len()].copy_from_slice(data);
        self.sent_len = data.len();
        Ok(())
    }
    fn receive(&mut self, buffer: &mut [u8]) -> Result<usize, TransportError> {
        if self.receive_len == 0 {
            return Ok(0);
        }
        if buffer.len() < self.receive_len {
            return Err(TransportError::BufferTooSmall);
        }
        buffer[..self.receive_len].copy_from_slice(&self.receive_data[..self.receive_len]);
        let len = self.receive_len;
        self.receive_len = 0;
        Ok(len)
    }
}

fn config(sender_id: u32, remote_id: u32) -> RastaConfig {
    RastaConfig {
        sender_id,
        remote_id,
        safety_code: SafetyCodeConfig::default(),
        redundancy: RedundancyConfig::default(),
        t_max: 2000,
        initial_seq: 0,
        heartbeat_interval_ms: 500,
        n_send_max: 16,
        t_seq: 50,
    }
}

#[test]
fn test_connection_handshake_start() {
    let clock = MockClock { time: 0 };
    let timer = MockTimer {
        end_time: 0,
        running: false,
    };
    let mut conn = RastaConnection::new(
        SimpleMockTransport::empty(),
        SimpleMockTransport::empty(),
        timer,
        clock,
        config(123, 456),
    );

    assert_eq!(conn.state_machine.current_state, RastaState::Closed);
    conn.connect().expect("Connect failed");
    assert_eq!(conn.state_machine.current_state, RastaState::Start);
}

#[test]
fn failed_connreq_send_keeps_connection_closed_and_sequence_uncommitted() {
    let clock = MockClock { time: 0 };
    let timer = MockTimer {
        end_time: 0,
        running: false,
    };
    let mut conn = RastaConnection::new(
        FailingTransport,
        FailingTransport,
        timer,
        clock,
        config(123, 456),
    );

    assert_eq!(
        conn.connect(),
        Err(crate::core::error::ConnectionError::Transport(
            TransportError::SendFailed
        ))
    );
    assert_eq!(conn.state_machine.current_state, RastaState::Closed);
    assert_eq!(conn.sequence.next_tx_value(), 0);
}

#[test]
fn receive_failure_is_not_treated_as_no_data() {
    let clock = MockClock { time: 0 };
    let timer = MockTimer {
        end_time: 0,
        running: false,
    };
    let mut conn = RastaConnection::new(
        ReceiveFailTransport,
        ReceiveFailTransport,
        timer,
        clock,
        config(123, 456),
    );
    conn.connect().unwrap();

    assert_eq!(
        conn.process(),
        Err(crate::core::error::ConnectionError::Transport(
            TransportError::ReceiveFailed
        ))
    );
    assert_eq!(conn.state_machine.current_state, RastaState::Start);
}

#[test]
fn test_redundancy_discards_duplicate_channel_copy() {
    let payload = b"safe-pdu";
    let total =
        payload.len() + RedundancyLayer::<SimpleMockTransport, SimpleMockTransport>::HEADER_SIZE;
    let mut frame = [0u8; 520];
    frame[..2].copy_from_slice(&(total as u16).to_le_bytes());
    frame[4..8].copy_from_slice(&0u32.to_le_bytes());
    frame[8..total].copy_from_slice(payload);

    let mut redundancy = RedundancyLayer::with_config(
        SimpleMockTransport::with_receive(&frame[..total]),
        SimpleMockTransport::with_receive(&frame[..total]),
        RedundancyConfig::default(),
    );

    let mut out = [0u8; 32];
    let len = redundancy.receive(&mut out).unwrap();
    assert_eq!(&out[..len], payload);

    let second = redundancy.receive(&mut out).unwrap();
    assert_eq!(second, 0);
}

fn redundancy_test_frame(sequence: u32, payload: &[u8]) -> [u8; 520] {
    let mut frame = [0u8; 520];
    let total = RedundancyLayer::<SimpleMockTransport, SimpleMockTransport>::HEADER_SIZE
        .checked_add(payload.len())
        .expect("test frame length is bounded");
    frame[..2].copy_from_slice(
        &u16::try_from(total)
            .expect("test frame length fits u16")
            .to_le_bytes(),
    );
    frame[4..8].copy_from_slice(&sequence.to_le_bytes());
    frame[8..total].copy_from_slice(payload);
    frame
}

#[test]
fn fresh_redundancy_session_rejects_nonzero_first_sequence() {
    let frame = redundancy_test_frame(1, b"must-wait-for-zero");
    let total = 8 + b"must-wait-for-zero".len();
    let mut redundancy = RedundancyLayer::with_config(
        SimpleMockTransport::with_receive(&frame[..total]),
        SimpleMockTransport::empty(),
        RedundancyConfig::default(),
    );

    let mut output = [0u8; 32];
    assert_eq!(redundancy.receive(&mut output).unwrap(), 0);
}

#[test]
fn outer_reordering_waits_for_zero_and_delivers_contiguously() {
    let frame_one = redundancy_test_frame(1, b"one");
    let frame_zero = redundancy_test_frame(0, b"zero");
    let mut redundancy = RedundancyLayer::with_config(
        SimpleMockTransport::with_receive(&frame_one[..11]),
        SimpleMockTransport::with_receive(&frame_zero[..12]),
        RedundancyConfig::default(),
    );
    redundancy
        .send(b"local session opener")
        .expect("one local outer frame makes reordered peer traffic admissible");

    let mut output = [0u8; 32];
    let first = redundancy.receive(&mut output).unwrap();
    assert_eq!(&output[..first], b"zero");
    let second = redundancy.receive(&mut output).unwrap();
    assert_eq!(&output[..second], b"one");
}

#[test]
fn test_retransmission_buffer() {
    let mut rb = RetransmissionBuffer::new();
    let packet = Packet {
        receiver_id: 1,
        sender_id: 2,
        sequence_number: 100,
        confirmed_sequence_number: 0,
        timestamp: 0,
        confirmed_timestamp: 0,
        packet_type: PacketType::Data,
        payload: [0u8; 256],
        payload_len: 0,
    };

    assert!(rb.store(packet));
    assert_eq!(rb.count(), 1);

    let retrieved = rb.get_packet(100).expect("Packet not found");
    assert_eq!(retrieved.sequence_number, 100);

    rb.clear_up_to(100);
    assert_eq!(rb.count(), 0);
}

#[test]
fn test_time_supervision() {
    let supervisor = TimeSupervisor::new(2000);

    assert!(supervisor.validate(3000, 1500).is_ok());
    assert_eq!(
        supervisor.validate(3000, 900),
        Err(TimeSupervisionError::TimestampTooOld)
    );
    assert_eq!(
        supervisor.validate(3000, 3200),
        Err(TimeSupervisionError::TimestampTooFarInFuture)
    );
}

#[test]
fn test_application_receive_queue() {
    let clock = MockClock { time: 0 };
    let timer = MockTimer {
        end_time: 0,
        running: false,
    };
    let mut conn = RastaConnection::new(
        SimpleMockTransport::empty(),
        SimpleMockTransport::empty(),
        timer,
        clock,
        config(1, 2),
    );

    conn.force_state_for_test(RastaState::Start);
    conn.sequence.accept_initial_rx(99);
    conn.force_state_for_test(RastaState::Up);
    let valid_cspdu = conn.confirmed_by_peer();

    let mut packet = Packet {
        receiver_id: 1,
        sender_id: 2,
        sequence_number: 100,
        confirmed_sequence_number: valid_cspdu,
        timestamp: 0,
        confirmed_timestamp: 0,
        packet_type: PacketType::Data,
        payload: [0; 256],
        payload_len: 7,
    };
    packet.payload[0..2].copy_from_slice(&5u16.to_le_bytes());
    packet.payload[2..7].copy_from_slice(b"hello");

    let mut wire = [0u8; 512];
    let len = packet
        .serialize(&mut wire, &SafetyCodeConfig::default())
        .unwrap();
    let mut rl_frame = [0u8; 520];
    let total = len + RedundancyLayer::<SimpleMockTransport, SimpleMockTransport>::HEADER_SIZE;
    rl_frame[..2].copy_from_slice(&(total as u16).to_le_bytes());
    rl_frame[4..8].copy_from_slice(&0u32.to_le_bytes());
    rl_frame[8..total].copy_from_slice(&wire[..len]);

    conn.redundancy = RedundancyLayer::with_config(
        SimpleMockTransport::with_receive(&rl_frame[..total]),
        SimpleMockTransport::empty(),
        RedundancyConfig::default(),
    );
    conn.process().unwrap();

    let mut out = [0u8; 16];
    let received = conn.receive_data(&mut out).unwrap();
    assert_eq!(&out[..received], b"hello");
}

#[test]
fn failed_transport_does_not_advance_snt_or_retain_unsent_data() {
    let clock = MockClock { time: 0 };
    let timer = MockTimer {
        end_time: 0,
        running: false,
    };
    let mut conn = RastaConnection::new(
        FailingTransport,
        FailingTransport,
        timer,
        clock,
        config(1, 2),
    );
    conn.force_state_for_test(RastaState::Start);
    conn.force_state_for_test(RastaState::Up);
    let snt_before = conn.sequence.next_tx_value();

    assert_eq!(
        conn.send_packet(PacketType::Data, b"not sent"),
        Err(crate::core::error::ConnectionError::Transport(
            TransportError::SendFailed
        ))
    );
    assert_eq!(conn.sequence.next_tx_value(), snt_before);
    assert_eq!(conn.retransmission.count(), 0);
}

#[test]
fn failed_redundancy_send_does_not_consume_redundancy_sequence() {
    let state_a = Rc::new(RefCell::new(ToggleTransportState {
        fail_send: true,
        sent: Vec::new(),
    }));
    let state_b = Rc::new(RefCell::new(ToggleTransportState {
        fail_send: true,
        sent: Vec::new(),
    }));
    let mut redundancy = RedundancyLayer::with_config(
        ToggleTransport {
            state: state_a.clone(),
        },
        ToggleTransport {
            state: state_b.clone(),
        },
        RedundancyConfig::default(),
    );

    assert_eq!(
        redundancy.send(b"first attempt"),
        Err(TransportError::SendFailed)
    );
    state_a.borrow_mut().fail_send = false;
    state_b.borrow_mut().fail_send = false;
    redundancy.send(b"retry").unwrap();

    for state in [state_a, state_b] {
        let borrowed = state.borrow();
        let frame = borrowed.sent.first().expect("retry frame must be captured");
        assert_eq!(
            u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]),
            0
        );
    }
}
