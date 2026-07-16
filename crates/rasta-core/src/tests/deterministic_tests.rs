// Deterministic simulation tests for the Rust Safety and Retransmission Layer.
//
// These tests execute fully in-memory utilizing a deterministic clock,
// deterministic timers, and a shared packet bus with fault-injection capabilities.
// This validates protocol behavior, edge cases, and state transitions
// without calling OS-level sockets or timers.

use crate::core::RastaConnection;
use crate::core::config::{RastaConfig, RedundancyConfig};
use crate::core::message_type::PacketType;
use crate::core::safety_code::{SafetyCodeConfig, SafetyCodeMode};
use crate::core::state_machine::RastaState;
use rasta_platform::{Clock, Timer, Transport, TransportError};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::format;
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

// --- Platform trait mocks ---

#[derive(Clone)]
struct DeterministicClock {
    time: Rc<RefCell<u32>>,
}

impl DeterministicClock {
    fn new() -> Self {
        Self {
            time: Rc::new(RefCell::new(0)),
        }
    }

    fn advance(&self, ms: u32) {
        let mut t = self.time.borrow_mut();
        *t = t.wrapping_add(ms);
    }

    fn set(&self, ms: u32) {
        *self.time.borrow_mut() = ms;
    }
}

impl Clock for DeterministicClock {
    fn now_ms(&self) -> u32 {
        *self.time.borrow()
    }
}

#[derive(Clone)]
struct DeterministicTimer {
    clock: DeterministicClock,
    start_time: u32,
    duration: u32,
    running: bool,
}

impl DeterministicTimer {
    fn new(clock: DeterministicClock) -> Self {
        Self {
            clock,
            start_time: 0,
            duration: 0,
            running: false,
        }
    }
}

impl Timer for DeterministicTimer {
    fn start(&mut self, duration_ms: u32) {
        self.start_time = self.clock.now_ms();
        self.duration = duration_ms;
        self.running = true;
    }

    fn expired(&self) -> bool {
        if !self.running {
            return false;
        }
        let now = self.clock.now_ms();
        now.wrapping_sub(self.start_time) >= self.duration
    }

    fn stop(&mut self) {
        self.running = false;
    }
}

// --- Fault Injection Shared Packet Bus ---

struct SharedBus {
    a_to_b: VecDeque<Vec<u8>>,
    b_to_a: VecDeque<Vec<u8>>,
    drop_next: bool,
    drop_pdu_type: Option<PacketType>,
    duplicate_next: bool,
    delay_next: bool,
    delayed_pkt: Option<Vec<u8>>,
    reorder_next: bool,
    reorder_buffer: Option<Vec<u8>>,
    corrupt_next_byte: bool,
    block_a_to_b: bool,
    corrupt_version: bool,
    append_pdu_trailing_byte: bool,
    corrupt_cspdu: Option<u32>,
    fail_next_a_to_b_send: bool,
    fail_next_b_to_a_send: bool,
}

impl SharedBus {
    fn new() -> Self {
        Self {
            a_to_b: VecDeque::new(),
            b_to_a: VecDeque::new(),
            drop_next: false,
            drop_pdu_type: None,
            duplicate_next: false,
            delay_next: false,
            delayed_pkt: None,
            reorder_next: false,
            reorder_buffer: None,
            corrupt_next_byte: false,
            block_a_to_b: false,
            corrupt_version: false,
            append_pdu_trailing_byte: false,
            corrupt_cspdu: None,
            fail_next_a_to_b_send: false,
            fail_next_b_to_a_send: false,
        }
    }
}

struct BusTransport {
    bus: Rc<RefCell<SharedBus>>,
    is_node_a: bool,
}

impl Transport for BusTransport {
    fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        let mut bus = self.bus.borrow_mut();

        let fail_this_send = if self.is_node_a {
            let fail = bus.fail_next_a_to_b_send;
            bus.fail_next_a_to_b_send = false;
            fail
        } else {
            let fail = bus.fail_next_b_to_a_send;
            bus.fail_next_b_to_a_send = false;
            fail
        };
        if fail_this_send {
            return Err(TransportError::SendFailed);
        }

        if self.is_node_a && bus.block_a_to_b {
            return Ok(()); // packet black-holed
        }

        // Determine PDU Type from raw data
        // Redundancy frame starts with 2 bytes length, 2 bytes type. Safety PDU starts at byte 8.
        // Safety PDU has 2 bytes length, 2 bytes type. Thus, packet type is at bytes 10..12.
        let mut pdu_type = None;
        if data.len() >= 12 {
            let type_val = u16::from_le_bytes([data[10], data[11]]);
            pdu_type = PacketType::from_u16(type_val);
        }

        if bus.drop_next {
            bus.drop_next = false;
            return Ok(());
        }

        if let Some(drop_type) = bus.drop_pdu_type
            && pdu_type == Some(drop_type)
        {
            bus.drop_pdu_type = None;
            return Ok(());
        }

        let mut pkt = data.to_vec();
        if bus.corrupt_next_byte {
            bus.corrupt_next_byte = false;
            if pkt.len() > 15 {
                pkt[15] ^= 0xFF; // Flip bits to corrupt check code
            }
        }

        if bus.corrupt_version {
            bus.corrupt_version = false;
            // Redundancy header (8) + RaSTA header (28) = connection payload offset 36.
            if pkt.len() >= 40 {
                pkt[36..40].copy_from_slice(b"9999");
            }
        }

        if let Some(cspdu) = bus.corrupt_cspdu.take() {
            // Redundancy header (8) + CSPDU offset within the RaSTA header (16).
            if pkt.len() >= 28 {
                pkt[24..28].copy_from_slice(&cspdu.to_le_bytes());
            }
        }

        if bus.append_pdu_trailing_byte {
            bus.append_pdu_trailing_byte = false;
            pkt.push(0xA5);
            let outer_len = u16::try_from(pkt.len()).expect("test frame length fits in u16");
            pkt[0..2].copy_from_slice(&outer_len.to_le_bytes());
        }

        if bus.delay_next {
            bus.delay_next = false;
            bus.delayed_pkt = Some(pkt);
            return Ok(());
        }

        let mut packets_to_push = Vec::new();

        if bus.duplicate_next {
            bus.duplicate_next = false;
            packets_to_push.push(pkt.clone());
            packets_to_push.push(pkt);
        } else {
            if bus.reorder_next {
                if let Some(first) = bus.reorder_buffer.take() {
                    packets_to_push.push(pkt);
                    packets_to_push.push(first);
                    bus.reorder_next = false;
                } else {
                    bus.reorder_buffer = Some(pkt);
                }
            } else {
                packets_to_push.push(pkt);
            }
        }

        if !packets_to_push.is_empty() {
            let queue = if self.is_node_a {
                &mut bus.a_to_b
            } else {
                &mut bus.b_to_a
            };
            for p in packets_to_push {
                queue.push_back(p);
            }
        }

        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<usize, TransportError> {
        let mut bus = self.bus.borrow_mut();
        let queue = if self.is_node_a {
            &mut bus.b_to_a
        } else {
            &mut bus.a_to_b
        };

        if let Some(pkt) = queue.pop_front() {
            if pkt.len() > buffer.len() {
                return Err(TransportError::BufferTooSmall);
            }
            buffer[..pkt.len()].copy_from_slice(&pkt);
            Ok(pkt.len())
        } else {
            Ok(0)
        }
    }
}

struct DummyTransport;
impl Transport for DummyTransport {
    fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::SendFailed)
    }
    fn receive(&mut self, _buffer: &mut [u8]) -> Result<usize, TransportError> {
        Ok(0)
    }
}

// --- Test helper logic ---

type TestConnection =
    RastaConnection<BusTransport, DummyTransport, DeterministicTimer, DeterministicClock>;

fn make_configs(mode: SafetyCodeMode) -> (RastaConfig, RastaConfig) {
    let safety_a = match mode {
        SafetyCodeMode::None => SafetyCodeConfig {
            mode,
            md4_initial_value: [0; 16],
        },
        SafetyCodeMode::Md4Low8 => {
            SafetyCodeConfig::md4_low8(SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE)
        }
        SafetyCodeMode::Md4Full16 => SafetyCodeConfig {
            mode,
            md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
        },
    };
    let safety_b = safety_a;

    let config_a = RastaConfig {
        sender_id: 0x1111,
        remote_id: 0x2222,
        safety_code: safety_a,
        redundancy: RedundancyConfig::default(),
        t_max: 2000,
        initial_seq: 100,
        heartbeat_interval_ms: 500,
        n_send_max: 10,
        t_seq: 100,
    };

    let config_b = RastaConfig {
        sender_id: 0x2222,
        remote_id: 0x1111,
        safety_code: safety_b,
        redundancy: RedundancyConfig::default(),
        t_max: 2000,
        initial_seq: 500,
        heartbeat_interval_ms: 500,
        n_send_max: 10,
        t_seq: 100,
    };

    (config_a, config_b)
}

fn flush_processing(conn_a: &mut TestConnection, conn_b: &mut TestConnection) {
    // The DIN service sequence opens the higher-ID server into Down before the
    // lower-ID client request is processed. Most numbered scenarios focus on
    // the subsequent wire exchange, so perform that explicit server service
    // step here when their setup has just opened the client.
    if conn_a.state_machine.current_state == RastaState::Start
        && conn_b.state_machine.current_state == RastaState::Closed
    {
        conn_b
            .connect()
            .expect("server OpenConnection service unexpectedly failed");
        assert_eq!(conn_b.state_machine.current_state, RastaState::Down);
    }
    for _ in 0..10 {
        conn_a
            .process()
            .expect("node A processing unexpectedly failed");
        conn_b
            .process()
            .expect("node B processing unexpectedly failed");
    }
}

fn make_pair(
    mode: SafetyCodeMode,
) -> (
    DeterministicClock,
    Rc<RefCell<SharedBus>>,
    TestConnection,
    TestConnection,
) {
    let (cfg_a, cfg_b) = make_configs(mode);
    make_pair_with_configs(cfg_a, cfg_b)
}

fn make_pair_with_configs(
    cfg_a: RastaConfig,
    cfg_b: RastaConfig,
) -> (
    DeterministicClock,
    Rc<RefCell<SharedBus>>,
    TestConnection,
    TestConnection,
) {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );
    (clock, bus, conn_a, conn_b)
}

fn establish(conn_a: &mut TestConnection, conn_b: &mut TestConnection) {
    conn_b
        .connect()
        .expect("server OpenConnection service must enter Down");
    assert_eq!(conn_b.state_machine.current_state, RastaState::Down);
    conn_a.connect().expect("connection request must be sent");
    flush_processing(conn_a, conn_b);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
}

fn frame_type(frame: &[u8]) -> PacketType {
    let bytes = frame.get(10..12).expect("test frame has a PDU type");
    PacketType::from_u16(u16::from_le_bytes([bytes[0], bytes[1]]))
        .expect("test frame has a known PDU type")
}

fn frame_sequence(frame: &[u8]) -> u32 {
    let bytes = frame.get(20..24).expect("test frame has a sequence number");
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn frame_redundancy_sequence(frame: &[u8]) -> u32 {
    let bytes = frame
        .get(4..8)
        .expect("test frame has a redundancy sequence number");
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn frame_cspdu(frame: &[u8]) -> u32 {
    let bytes = frame.get(24..28).expect("test frame has a CSPDU");
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn frame_confirmed_timestamp(frame: &[u8]) -> u32 {
    let bytes = frame
        .get(32..36)
        .expect("test frame has a confirmed timestamp");
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn frame_disconnect_reason(frame: &[u8]) -> u16 {
    assert_eq!(frame_type(frame), PacketType::DisconnectionRequest);
    let bytes = frame
        .get(38..40)
        .expect("test disconnection frame has a standard reason");
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn valid_connection_payload() -> [u8; 14] {
    let mut payload = [0u8; 14];
    payload[0..4].copy_from_slice(b"0303");
    payload[4..6].copy_from_slice(&10u16.to_le_bytes());
    payload
}

// --- 23 Scenario Deterministic Test Suite ---

#[test]
fn test_scenario_1_connection_setup() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );

    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);

    conn_a.connect().unwrap();
    assert_eq!(conn_a.state_machine.current_state, RastaState::Start);

    flush_processing(&mut conn_a, &mut conn_b);

    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
}

#[test]
fn test_scenario_2_bidirectional_data() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Send A -> B
    conn_a.send_packet(PacketType::Data, b"AtoB").unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    assert!(conn_b.has_received_data());
    let mut buf = [0u8; 16];
    let n = conn_b.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"AtoB");

    // Send B -> A
    conn_b.send_packet(PacketType::Data, b"BtoA").unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    assert!(conn_a.has_received_data());
    let n = conn_a.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"BtoA");
}

#[test]
fn test_scenario_3_100_messages() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    for i in 0..100 {
        let msg = format!("msg{}", i);
        conn_a
            .send_packet(PacketType::Data, msg.as_bytes())
            .unwrap();
        conn_b
            .send_packet(PacketType::Data, msg.as_bytes())
            .unwrap();
        flush_processing(&mut conn_a, &mut conn_b);

        let mut buf_a = [0u8; 32];
        let mut buf_b = [0u8; 32];
        let na = conn_a.receive_data(&mut buf_a).unwrap();
        let nb = conn_b.receive_data(&mut buf_b).unwrap();
        assert_eq!(&buf_a[..na], msg.as_bytes());
        assert_eq!(&buf_b[..nb], msg.as_bytes());
    }
}

#[test]
fn test_scenario_4_idle_heartbeats() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);

    // Let 600 ms pass (heartbeat interval is 500 ms)
    clock.advance(600);
    conn_a.process().unwrap();

    // Verify a packet was sent on the bus
    let mut bus_locked = bus.borrow_mut();
    assert!(!bus_locked.a_to_b.is_empty());
    let last_sent = bus_locked.a_to_b.pop_back().unwrap();
    let type_val = u16::from_le_bytes([last_sent[10], last_sent[11]]);
    assert_eq!(PacketType::from_u16(type_val), Some(PacketType::Heartbeat));
}

#[test]
fn test_scenario_5_graceful_disconnect() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Initiator disconnects
    conn_a.disconnect().unwrap();
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);

    // B receives the DisconnectionRequest and enters the DIN Closed state.
    flush_processing(&mut conn_a, &mut conn_b);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);
}

#[test]
fn test_scenario_6_abrupt_peer_disappearance() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Peer B vanishes. A stops receiving packets.
    // Advance time beyond t_max (2000 ms)
    clock.advance(2500);
    let res = conn_a.process();
    assert_eq!(res, Err(crate::core::error::ConnectionError::SafetyTimeout));
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
}

#[test]
fn test_scenario_7_incoming_message_timeout() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Advance clock past t_max
    clock.advance(2100);
    assert_eq!(
        conn_a.process(),
        Err(crate::core::error::ConnectionError::SafetyTimeout)
    );
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
}

#[test]
fn test_scenario_8_one_lost_data_pdu() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Inject drop on next Data packet
    bus.borrow_mut().drop_pdu_type = Some(PacketType::Data);

    conn_a.send_packet(PacketType::Data, b"lost").unwrap();
    conn_a.send_packet(PacketType::Data, b"next").unwrap();

    flush_processing(&mut conn_a, &mut conn_b);

    // Since the first packet was lost, B detects a gap.
    // It queues the "next" packet in DeferQueue and starts the T_SEQ timer.
    // In our test, if we advance time past T_SEQ (100 ms) and call process(), B will request retransmission.
    clock.advance(150);
    flush_processing(&mut conn_a, &mut conn_b);

    // Both packets should now be recovered and processed
    let mut buf = [0u8; 16];
    let n1 = conn_b.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n1], b"lost");
    let n2 = conn_b.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n2], b"next");
}

#[test]
fn test_scenario_9_multiple_lost_messages() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Drop two sequential data packets
    bus.borrow_mut().drop_next = true; // drops first send
    conn_a.send_packet(PacketType::Data, b"lost1").unwrap();

    bus.borrow_mut().drop_next = true; // drops second send
    conn_a.send_packet(PacketType::Data, b"lost2").unwrap();

    conn_a.send_packet(PacketType::Data, b"received3").unwrap();

    flush_processing(&mut conn_a, &mut conn_b);
    clock.advance(150); // expire T_SEQ
    flush_processing(&mut conn_a, &mut conn_b);

    let mut buf = [0u8; 16];
    let n1 = conn_b.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n1], b"lost1");
    let n2 = conn_b.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n2], b"lost2");
    let n3 = conn_b.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n3], b"received3");
}

#[test]
fn test_scenario_10_duplicate_pdu() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    bus.borrow_mut().duplicate_next = true;
    conn_a.send_packet(PacketType::Data, b"dup").unwrap();

    flush_processing(&mut conn_a, &mut conn_b);

    // Verify it is processed exactly once (no duplicates in B's app queue)
    let mut buf = [0u8; 16];
    let n = conn_b.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"dup");
    assert!(!conn_b.has_received_data());
}

#[test]
fn test_scenario_11_reordered_pdu() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Reorder two packets: B receives second packet first, then first packet
    bus.borrow_mut().reorder_next = true;
    conn_a.send_packet(PacketType::Data, b"first").unwrap();
    conn_a.send_packet(PacketType::Data, b"second").unwrap();

    flush_processing(&mut conn_a, &mut conn_b);

    // B should defer "second", receive "first", and immediately process both in order
    let mut buf = [0u8; 16];
    let n1 = conn_b.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n1], b"first");
    let n2 = conn_b.receive_data(&mut buf).unwrap();
    assert_eq!(&buf[..n2], b"second");
}

#[test]
fn test_scenario_12_delayed_pdu() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Hold the first complete wire frame and deliver the second one first.
    bus.borrow_mut().delay_next = true;
    conn_a.send_packet(PacketType::Data, b"delayed").unwrap();
    conn_a.send_packet(PacketType::Data, b"immediate").unwrap();

    // The second frame is deferred because its predecessor is missing.
    conn_b.process().unwrap();
    assert!(!conn_b.has_received_data());

    let delayed = bus
        .borrow_mut()
        .delayed_pkt
        .take()
        .expect("the first frame must be held by the test transport");
    bus.borrow_mut().a_to_b.push_back(delayed);
    conn_b.process().unwrap();
    conn_b
        .process()
        .expect("the contiguous outer frame must drain on the next poll");

    let mut output = [0u8; 16];
    let first_len = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..first_len], b"delayed");
    let second_len = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..second_len], b"immediate");
    assert!(!conn_b.has_received_data());
}

#[test]
fn test_scenario_13_corrupted_byte() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    // Corruption is only detectable when an integrity code is configured.
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::Md4Low8);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Corrupt next byte sent from A
    bus.borrow_mut().corrupt_next_byte = true;
    conn_a.send_packet(PacketType::Data, b"corrupted").unwrap();

    conn_b.process().unwrap();
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
    assert_eq!(conn_b.error_counters.checksum_failures, 1);
    assert!(!conn_b.has_received_data());
}

#[test]
fn test_scenario_14_invalid_safety_code() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::Md4Low8);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Corrupt a serialized, checksummed Data PDU after its safety code was written.
    bus.borrow_mut().corrupt_next_byte = true;
    conn_a
        .send_packet(PacketType::Data, b"must be discarded")
        .unwrap();

    // DIN requires rejection/counting of this PDU, not a generic disconnect.
    conn_b.process().unwrap();
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
    assert!(!conn_b.has_received_data());
}

#[test]
fn test_scenario_15_invalid_message_length() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Keep the inner PDU length unchanged but add one byte to the accepted
    // redundancy frame. A strict PDU parser must reject the trailing byte.
    bus.borrow_mut().append_pdu_trailing_byte = true;
    conn_a.send_packet(PacketType::Heartbeat, &[]).unwrap();
    let result = conn_b.process();
    assert_eq!(
        result,
        Err(crate::core::error::ConnectionError::Packet(
            crate::core::error::PacketError::InvalidLength
        ))
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
}

#[test]
fn test_scenario_16_invalid_protocol_version() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    // Corrupt protocol version of ConnectionRequest
    conn_b.connect().unwrap();
    bus.borrow_mut().corrupt_version = true;
    conn_a.connect().unwrap();

    let result = conn_b.process();
    assert_eq!(
        result,
        Err(crate::core::error::ConnectionError::ProtocolViolation)
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);

    let reply = bus
        .borrow_mut()
        .b_to_a
        .pop_front()
        .expect("version mismatch must emit a DisconnectionRequest");
    assert_eq!(
        PacketType::from_u16(u16::from_le_bytes([reply[10], reply[11]])),
        Some(PacketType::DisconnectionRequest)
    );
    assert_eq!(u16::from_le_bytes([reply[38], reply[39]]), 6);
}

#[test]
fn test_scenario_17_invalid_confirmed_sequence_number() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Leave one B->A Data PDU unconfirmed and retained.
    bus.borrow_mut().drop_next = true;
    conn_b.send_packet(PacketType::Data, b"retain me").unwrap();
    assert_eq!(conn_b.retransmission.count(), 1);

    // Inject an acknowledgement for a sequence number B has never sent.
    bus.borrow_mut().corrupt_cspdu = Some(999_999);
    conn_a.send_packet(PacketType::Data, b"bad ack").unwrap();
    assert_eq!(conn_b.process(), Ok(()));
    assert_eq!(conn_b.retransmission.count(), 1);
    assert_eq!(conn_b.error_counters.ec_cs, 1);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
    assert!(bus.borrow().b_to_a.is_empty());
}

#[test]
fn test_scenario_18_full_retransmission_buffer() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (mut cfg_a, mut cfg_b) = make_configs(SafetyCodeMode::None);

    // Advertise a peer window larger than the local fixed storage so the real
    // fixed capacity (16) is exercised.
    cfg_a.n_send_max = 32;
    cfg_b.n_send_max = 32;

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    for index in 0..16 {
        let payload = [u8::try_from(index).unwrap()];
        conn_a.send_packet(PacketType::Data, &payload).unwrap();
    }
    assert_eq!(conn_a.retransmission.count(), 16);
    let queued_before = bus.borrow().a_to_b.len();

    let result = conn_a.send_packet(PacketType::Data, b"overflow");
    assert_eq!(result, Err(crate::core::error::ConnectionError::BufferFull));
    assert_eq!(conn_a.retransmission.count(), 16);
    assert_eq!(bus.borrow().a_to_b.len(), queued_before);

    for expected in 0..16u32 {
        let sequence = 102u32.wrapping_add(expected);
        assert!(
            conn_a.retransmission.get_packet(sequence).is_some(),
            "unconfirmed sequence {sequence} was overwritten"
        );
    }
}

#[test]
fn test_scenario_19_full_receive_buffer() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Fill the real eight-entry application receive queue through wire PDUs.
    for value in 0..8u8 {
        conn_a.send_packet(PacketType::Data, &[value]).unwrap();
        conn_b.process().unwrap();
    }
    conn_a.send_packet(PacketType::Data, b"overflow").unwrap();
    assert_eq!(
        conn_b.process(),
        Err(crate::core::error::ConnectionError::ReceiveQueueFull)
    );

    let mut output = [0u8; 16];
    for expected in 0..8u8 {
        let len = conn_b.receive_data(&mut output).unwrap();
        assert_eq!(&output[..len], &[expected]);
    }
    assert!(!conn_b.has_received_data());

    // The rejected PDU must not have advanced SNR. A later PDU exposes the gap,
    // allowing the retained application message to be retransmitted. First
    // confirm the eight regularly accepted Data PDUs: the rejected ninth Data
    // has exhausted A's all-PDU Nsendmax allowance and cannot be followed by a
    // Heartbeat until the peer advances CSPDU.
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a.process().unwrap();
    conn_a.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_b.process().unwrap();
    clock.advance(101);
    conn_b.process().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);
    let recovered = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..recovered], b"overflow");
    assert!(!conn_b.has_received_data());
}

#[test]
fn test_scenario_20_full_defer_queue() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);

    // Drop the first packet, send 5 more. Defer queue size is 4.
    bus.borrow_mut().drop_next = true;
    conn_a.send_packet(PacketType::Data, b"lost").unwrap();

    for i in 0..5 {
        let msg = format!("def{}", i);
        conn_a
            .send_packet(PacketType::Data, msg.as_bytes())
            .unwrap();
    }
    for _ in 0..5 {
        conn_b.process().unwrap();
    }
    assert_eq!(conn_b.redundancy.error_counters.defer_overflows, 1);
    clock.advance(101);
    conn_b.process().unwrap();
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRequested
    );
    assert_eq!(
        frame_type(
            bus.borrow()
                .b_to_a
                .front()
                .expect("defer overflow must send RetransmissionRequest")
        ),
        PacketType::RetransmissionRequest
    );

    flush_processing(&mut conn_a, &mut conn_b);
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRequested,
        "dropping the fifth outer deferred frame creates a second outer gap"
    );
    clock.advance(101);
    flush_processing(&mut conn_a, &mut conn_b);
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRunning,
        "the first recovery train also loses its tail to the full outer queue"
    );

    // The overflow discarded the tail outer frames, so place a later frame
    // behind that gap before starting its T_SEQ supervision.
    conn_a.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_b
        .process()
        .expect("the later Heartbeat must enter the outer defer queue");
    clock.advance(101);
    flush_processing(&mut conn_a, &mut conn_b);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
    let expected: [&[u8]; 6] = [b"lost", b"def0", b"def1", b"def2", b"def3", b"def4"];
    let mut output = [0u8; 16];
    for message in expected {
        let len = conn_b.receive_data(&mut output).unwrap();
        assert_eq!(&output[..len], message);
    }
    assert!(!conn_b.has_received_data());
}

#[test]
fn test_scenario_21_sequence_number_wraparound() {
    let mut seq = crate::core::sequence::SequenceHandler::with_initial_tx(0xFFFFFFFF);
    let next = seq.next_tx();
    assert_eq!(next, 0xFFFFFFFF);
    let wrapped = seq.next_tx();
    assert_eq!(wrapped, 0);
}

#[test]
fn test_scenario_22_timestamp_wraparound() {
    let clock = DeterministicClock::new();
    clock.set(0xFFFF_FFF0);
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);
    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);
    clock.advance(600);
    assert_eq!(clock.now_ms(), 584);

    conn_a.process().unwrap();
    conn_b.process().unwrap();
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
}

#[test]
fn test_scenario_23_reconnection_after_teardown() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);

    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_b,
    );

    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);

    // Disconnect
    conn_a.disconnect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);

    // Reconnect
    conn_a.connect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
}

#[test]
fn reconnect_resets_outgoing_redundancy_sequence_to_zero() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a.disconnect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);

    conn_b.connect().unwrap();
    conn_a.connect().unwrap();
    let request = bus
        .borrow_mut()
        .a_to_b
        .pop_front()
        .expect("reconnect must put a new ConnReq on the wire");
    assert_eq!(frame_type(&request), PacketType::ConnectionRequest);
    assert_eq!(
        frame_redundancy_sequence(&request),
        0,
        "each redundancy session starts at sequence zero"
    );
}

#[test]
fn reconnect_accepts_sequence_zero_from_a_fresh_peer_instance() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a.disconnect().unwrap();
    flush_processing(&mut conn_a, &mut conn_b);
    bus.borrow_mut().a_to_b.clear();
    bus.borrow_mut().b_to_a.clear();

    let (cfg_a, _) = make_configs(SafetyCodeMode::None);
    let mut fresh_conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock,
        cfg_a,
    );
    conn_b.connect().unwrap();
    fresh_conn_a.connect().unwrap();
    flush_processing(&mut fresh_conn_a, &mut conn_b);

    assert_eq!(fresh_conn_a.state_machine.current_state, RastaState::Up);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
}

#[test]
fn duplicate_connreq_from_second_redundancy_channel_stays_suppressed() {
    let clock = DeterministicClock::new();
    let bus = Rc::new(RefCell::new(SharedBus::new()));
    let (cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);
    let mut conn_a = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        BusTransport {
            bus: bus.clone(),
            is_node_a: true,
        },
        DeterministicTimer::new(clock.clone()),
        clock.clone(),
        cfg_a,
    );
    let mut conn_b = RastaConnection::new(
        BusTransport {
            bus: bus.clone(),
            is_node_a: false,
        },
        DummyTransport,
        DeterministicTimer::new(clock.clone()),
        clock,
        cfg_b,
    );

    conn_b.connect().unwrap();
    conn_a.connect().unwrap();
    assert_eq!(bus.borrow().a_to_b.len(), 2);
    conn_b.process().unwrap();
    assert_eq!(conn_b.state_machine.current_state, RastaState::Start);
    conn_b
        .process()
        .expect("the second channel copy of ConnReq must be discarded");
    assert_eq!(conn_b.state_machine.current_state, RastaState::Start);
}

// --- Audit regression tests ---

#[test]
fn server_rejects_wrong_connreq_address_without_changing_connection_state() {
    for mutation in ["sender", "receiver"] {
        let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
        conn_b.connect().unwrap();
        conn_a.connect().unwrap();
        {
            let mut shared = bus.borrow_mut();
            let request = shared
                .a_to_b
                .front_mut()
                .expect("ConnReq must be queued for authentication mutation");
            match mutation {
                "sender" => request[16..20].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()),
                "receiver" => request[12..16].copy_from_slice(&0u32.to_le_bytes()),
                _ => unreachable!("test mutation list is exhaustive"),
            }
        }

        assert_eq!(conn_b.process(), Ok(()));
        assert_eq!(conn_b.remote_id, 0x1111);
        assert_eq!(conn_b.state_machine.current_state, RastaState::Down);
        assert_eq!(conn_b.error_counters.ec_address, 1);
        assert!(bus.borrow().b_to_a.is_empty());
    }
}

#[test]
fn normal_user_disconnect_uses_reason_zero() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a.disconnect().unwrap();
    let frame = bus
        .borrow_mut()
        .a_to_b
        .pop_front()
        .expect("user disconnect must emit a wire PDU");
    assert_eq!(frame_disconnect_reason(&frame), 0);
}

#[test]
fn incoming_timeout_uses_reason_four_and_reports_failure() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    clock.advance(2_001);
    assert_eq!(
        conn_a.process(),
        Err(crate::core::error::ConnectionError::SafetyTimeout)
    );
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
    let frame = bus
        .borrow_mut()
        .a_to_b
        .pop_front()
        .expect("timeout must emit a wire PDU");
    assert_eq!(frame_disconnect_reason(&frame), 4);
}

#[test]
fn connection_establishment_uses_required_cspdu_values() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);

    conn_b.connect().unwrap();
    conn_a.connect().unwrap();
    let request = bus
        .borrow_mut()
        .a_to_b
        .pop_front()
        .expect("ConnReq must be on the wire");
    assert_eq!(frame_type(&request), PacketType::ConnectionRequest);
    assert_eq!(frame_cspdu(&request), 0);

    let request_sequence = frame_sequence(&request);
    bus.borrow_mut().a_to_b.push_back(request);
    conn_b.process().unwrap();
    let response = bus
        .borrow_mut()
        .b_to_a
        .pop_front()
        .expect("ConnResp must be on the wire");
    assert_eq!(frame_type(&response), PacketType::ConnectionResponse);
    assert_eq!(frame_cspdu(&response), request_sequence);
}

#[test]
fn invalid_connreq_cspdu_is_rejected_and_counted_without_state_change() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);

    conn_b.connect().unwrap();
    conn_a.connect().unwrap();
    {
        let mut shared = bus.borrow_mut();
        let request = shared
            .a_to_b
            .front_mut()
            .expect("ConnReq must be queued for mutation");
        request[24..28].copy_from_slice(&1u32.to_le_bytes());
    }

    assert_eq!(conn_b.process(), Ok(()));
    assert_eq!(conn_b.state_machine.current_state, RastaState::Down);
    assert_eq!(conn_b.error_counters.ec_cs, 1);
    assert!(bus.borrow().b_to_a.is_empty());
}

#[test]
fn unexpected_pdu_type_uses_reason_two() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    // First create a real outstanding B PDU so the forged ConnResp can carry
    // a valid CSPDU/CTSPDU and therefore reaches Table 18 instead of being
    // rejected by the earlier Table 13 confirmation check.
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    let confirming = bus
        .borrow_mut()
        .b_to_a
        .pop_front()
        .expect("B heartbeat must be available as confirmation reference");
    let confirmed_sequence = frame_sequence(&confirming);
    let confirmed_timestamp = u32::from_le_bytes(
        confirming
            .get(28..32)
            .expect("heartbeat has a timestamp")
            .try_into()
            .expect("timestamp field has four bytes"),
    );
    conn_a
        .send_packet(PacketType::ConnectionResponse, &valid_connection_payload())
        .unwrap();
    {
        let mut shared = bus.borrow_mut();
        let forged = shared
            .a_to_b
            .front_mut()
            .expect("forged ConnResp must be queued");
        forged[24..28].copy_from_slice(&confirmed_sequence.to_le_bytes());
        forged[32..36].copy_from_slice(&confirmed_timestamp.to_le_bytes());
    }
    assert_eq!(
        conn_b.process(),
        Err(crate::core::error::ConnectionError::ProtocolViolation)
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);
    let response = bus
        .borrow_mut()
        .b_to_a
        .pop_front()
        .expect("unexpected PDU must emit DisconnectionRequest");
    assert_eq!(frame_disconnect_reason(&response), 2);
}

#[test]
fn unavailable_retransmission_data_uses_reason_seven() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a
        .send_packet(PacketType::RetransmissionRequest, &[])
        .unwrap();
    assert_eq!(
        conn_b.process(),
        Err(crate::core::error::ConnectionError::ProtocolViolation)
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);
    let response = bus
        .borrow_mut()
        .b_to_a
        .pop_front()
        .expect("missing retained data must emit DisconnectionRequest");
    assert_eq!(frame_disconnect_reason(&response), 7);
}

#[test]
fn retransmission_wire_order_and_new_sequences_follow_din() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    bus.borrow_mut().drop_pdu_type = Some(PacketType::Data);
    conn_a.send_packet(PacketType::Data, b"lost").unwrap();
    conn_a.send_packet(PacketType::Data, b"next").unwrap();
    conn_b.process().unwrap();
    assert!(!conn_b.has_received_data());

    clock.advance(101);
    conn_b.process().unwrap();
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRequested
    );
    assert_eq!(
        frame_type(
            bus.borrow()
                .b_to_a
                .front()
                .expect("receiver must send RetransmissionRequest")
        ),
        PacketType::RetransmissionRequest
    );

    let original_confirmed_timestamps: Vec<u32> = (0..conn_a.retransmission.count())
        .map(|index| {
            conn_a
                .retransmission
                .packet_by_order(index)
                .expect("retained Data must be ordered")
                .confirmed_timestamp
        })
        .collect();
    let first_new_sequence = conn_a.sequence.next_tx_value();
    conn_a.process().unwrap();

    let shared = bus.borrow();
    let frames: Vec<&Vec<u8>> = shared.a_to_b.iter().collect();
    let types: Vec<PacketType> = frames.iter().map(|frame| frame_type(frame)).collect();
    assert_eq!(
        types,
        vec![
            PacketType::RetransmissionResponse,
            PacketType::RetransmittedData,
            PacketType::RetransmittedData,
            PacketType::Heartbeat,
        ]
    );
    let sequences: Vec<u32> = frames.iter().map(|frame| frame_sequence(frame)).collect();
    assert_eq!(
        sequences,
        vec![
            first_new_sequence,
            first_new_sequence.wrapping_add(1),
            first_new_sequence.wrapping_add(2),
            first_new_sequence.wrapping_add(3),
        ]
    );
    let retransmitted_confirmed_timestamps: Vec<u32> = frames[1..3]
        .iter()
        .map(|frame| frame_confirmed_timestamp(frame))
        .collect();
    assert_eq!(
        retransmitted_confirmed_timestamps, original_confirmed_timestamps,
        "RetrData must retain the CTSPDU initially entered in Data"
    );
    drop(shared);

    conn_b.process().unwrap();
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRunning
    );
    conn_b.process().unwrap();
    conn_b.process().unwrap();
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRunning
    );
    conn_b.process().unwrap();
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);

    let mut output = [0u8; 16];
    let first_len = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..first_len], b"lost");
    let second_len = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..second_len], b"next");
    assert!(!conn_b.has_received_data());
}

#[test]
fn in_sequence_retrreq_during_retransmission_running_closes_with_reason_two() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    bus.borrow_mut().drop_pdu_type = Some(PacketType::Data);
    conn_a.send_packet(PacketType::Data, b"lost").unwrap();
    conn_a.send_packet(PacketType::Data, b"ahead").unwrap();
    conn_b.process().unwrap();
    clock.advance(101);
    conn_b.process().unwrap();
    conn_a.process().unwrap();

    let response = bus
        .borrow()
        .a_to_b
        .front()
        .expect("RetrResp must start the retransmission response train")
        .clone();
    assert_eq!(frame_type(&response), PacketType::RetransmissionResponse);
    conn_b.process().unwrap();
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRunning
    );

    bus.borrow_mut().a_to_b.clear();
    conn_a
        .send_packet(PacketType::RetransmissionRequest, &[])
        .unwrap();
    {
        let mut shared = bus.borrow_mut();
        let request = shared
            .a_to_b
            .front_mut()
            .expect("injected RetrReq must be on the wire");
        request[4..8].copy_from_slice(
            &frame_redundancy_sequence(&response)
                .wrapping_add(1)
                .to_le_bytes(),
        );
        request[20..24].copy_from_slice(&frame_sequence(&response).wrapping_add(1).to_le_bytes());
    }

    assert_eq!(
        conn_b.process(),
        Err(crate::core::error::ConnectionError::ProtocolViolation)
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);
    let disconnect = bus
        .borrow_mut()
        .b_to_a
        .pop_back()
        .expect("RetrReq in RetransmissionRunning must emit DiscReq");
    assert_eq!(frame_disconnect_reason(&disconnect), 2);
}

#[test]
fn out_of_sequence_retrreq_during_retransmission_running_is_served_then_requests_resume() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);
    {
        let mut shared = bus.borrow_mut();
        shared.a_to_b.clear();
        shared.b_to_a.clear();
        shared.drop_pdu_type = Some(PacketType::Data);
    }

    conn_b
        .send_packet(PacketType::Data, b"retained-by-b")
        .unwrap();
    conn_b.force_state_for_test(RastaState::RetransmissionRunning);
    conn_a
        .send_packet(PacketType::RetransmissionRequest, &[])
        .unwrap();
    {
        let mut shared = bus.borrow_mut();
        let request = shared
            .a_to_b
            .front_mut()
            .expect("out-of-sequence RetrReq must be on the wire");
        let gap_sequence = frame_sequence(request).wrapping_add(1);
        request[20..24].copy_from_slice(&gap_sequence.to_le_bytes());
    }

    conn_b
        .process()
        .expect("an out-of-sequence RetrReq must be served while local recovery resumes");
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRequested
    );
    let types: Vec<PacketType> = bus
        .borrow()
        .b_to_a
        .iter()
        .map(|frame| frame_type(frame))
        .collect();
    assert_eq!(
        types,
        vec![
            PacketType::RetransmissionResponse,
            PacketType::RetransmittedData,
            PacketType::Heartbeat,
            PacketType::RetransmissionRequest,
        ]
    );
}

#[test]
fn invalid_connresp_cspdu_is_rejected_and_counted_without_state_change() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    conn_b.connect().unwrap();
    conn_a.connect().unwrap();
    conn_b.process().unwrap();
    {
        let mut shared = bus.borrow_mut();
        let response = shared
            .b_to_a
            .front_mut()
            .expect("ConnResp must be queued for mutation");
        let invalid = frame_cspdu(response).wrapping_add(1);
        response[24..28].copy_from_slice(&invalid.to_le_bytes());
    }

    assert_eq!(conn_a.process(), Ok(()));
    assert_eq!(conn_a.state_machine.current_state, RastaState::Start);
    assert_eq!(conn_a.error_counters.ec_cs, 1);
    assert!(bus.borrow().a_to_b.is_empty());
}

#[test]
fn invalid_local_service_uses_reason_five() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    assert_eq!(
        conn_a.connect(),
        Err(crate::core::error::ConnectionError::StateTransitionInvalid)
    );
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
    let disconnect = bus
        .borrow_mut()
        .a_to_b
        .pop_front()
        .expect("invalid local service must emit DisconnectionRequest");
    assert_eq!(frame_disconnect_reason(&disconnect), 5);
}

#[test]
fn valid_and_duplicate_cspdu_are_accepted_through_protocol_path() {
    let (_clock, _bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a.send_packet(PacketType::Data, b"confirmed").unwrap();
    assert_eq!(conn_a.retransmission.count(), 1);
    conn_b.process().unwrap();
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a.process().unwrap();
    assert_eq!(conn_a.retransmission.count(), 0);
    let confirmed = conn_a.confirmed_by_peer();

    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a.process().unwrap();
    assert_eq!(conn_a.confirmed_by_peer(), confirmed);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
}

#[test]
fn backward_cspdu_is_rejected_and_counted_without_disconnect() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a
        .send_packet(PacketType::Data, b"advance CSR")
        .unwrap();
    conn_b.process().unwrap();
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a.process().unwrap();
    let current_csr = conn_a.confirmed_by_peer();

    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    {
        let mut shared = bus.borrow_mut();
        let heartbeat = shared
            .b_to_a
            .front_mut()
            .expect("Heartbeat must be queued for CSPDU mutation");
        heartbeat[24..28].copy_from_slice(&current_csr.wrapping_sub(1).to_le_bytes());
    }
    assert_eq!(conn_a.process(), Ok(()));
    assert_eq!(conn_a.confirmed_by_peer(), current_csr);
    assert_eq!(conn_a.error_counters.ec_cs, 1);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
    assert!(bus.borrow().a_to_b.is_empty());
}

#[test]
fn cspdu_beyond_snt_cannot_clear_retained_data() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a.send_packet(PacketType::Data, b"retain").unwrap();
    assert_eq!(conn_a.retransmission.count(), 1);
    let unsent_sequence = conn_a.sequence.next_tx_value();
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    {
        let mut shared = bus.borrow_mut();
        let heartbeat = shared
            .b_to_a
            .front_mut()
            .expect("Heartbeat must be queued for CSPDU mutation");
        heartbeat[24..28].copy_from_slice(&unsent_sequence.to_le_bytes());
    }

    assert_eq!(conn_a.process(), Ok(()));
    assert_eq!(conn_a.retransmission.count(), 1);
    assert_eq!(conn_a.error_counters.ec_cs, 1);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
    let outbound_types: Vec<PacketType> = bus
        .borrow()
        .a_to_b
        .iter()
        .map(|frame| frame_type(frame))
        .collect();
    assert_eq!(outbound_types, vec![PacketType::Data]);
}

#[test]
fn cspdu_validation_and_buffer_release_work_across_u32_wrap() {
    let (mut cfg_a, cfg_b) = make_configs(SafetyCodeMode::None);
    cfg_a.initial_seq = u32::MAX - 1;
    let (_clock, _bus, mut conn_a, mut conn_b) = make_pair_with_configs(cfg_a, cfg_b);
    establish(&mut conn_a, &mut conn_b);

    conn_a.send_packet(PacketType::Data, b"wrapped").unwrap();
    assert!(conn_a.retransmission.get_packet(0).is_some());
    conn_b.process().unwrap();
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a.process().unwrap();

    assert_eq!(conn_a.confirmed_by_peer(), 0);
    assert_eq!(conn_a.retransmission.count(), 0);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
}

#[test]
fn remote_nsendmax_limits_outstanding_data_and_release_reopens_window() {
    let (cfg_a, mut cfg_b) = make_configs(SafetyCodeMode::None);
    cfg_b.n_send_max = 2;
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair_with_configs(cfg_a, cfg_b);
    establish(&mut conn_a, &mut conn_b);
    assert_eq!(conn_a.remote_send_window(), 2);

    // The setup Heartbeat also consumes the peer's all-PDU allowance. Obtain
    // its explicit peer confirmation before exercising the two-slot Data
    // window in isolation.
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a.process().unwrap();
    conn_a.send_packet(PacketType::Data, b"one").unwrap();
    conn_a.send_packet(PacketType::Data, b"two").unwrap();
    let queued = bus.borrow().a_to_b.len();
    assert_eq!(
        conn_a.send_packet(PacketType::Data, b"blocked"),
        Err(crate::core::error::ConnectionError::BufferFull)
    );
    assert_eq!(bus.borrow().a_to_b.len(), queued);

    conn_b.process().unwrap();
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a.process().unwrap();
    assert_eq!(conn_a.retransmission.count(), 1);
    conn_a.send_packet(PacketType::Data, b"three").unwrap();
    assert_eq!(conn_a.retransmission.count(), 2);
}

#[test]
fn peer_timestamp_is_not_compared_with_the_unsynchronised_local_clock() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a.send_packet(PacketType::Heartbeat, &[]).unwrap();
    {
        let mut shared = bus.borrow_mut();
        let heartbeat = shared
            .a_to_b
            .front_mut()
            .expect("Heartbeat must be queued for timestamp mutation");
        heartbeat[28..32].copy_from_slice(&0u32.wrapping_sub(2_001).to_le_bytes());
    }

    conn_b
        .process()
        .expect("TSPDU belongs to the peer clock and must only be echoed");
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
    assert!(bus.borrow().b_to_a.is_empty());
}

#[test]
fn adaptive_ti_uses_tmax_minus_round_trip_and_expires_at_the_exact_boundary() {
    let (mut cfg_a, mut cfg_b) = make_configs(SafetyCodeMode::None);
    cfg_a.heartbeat_interval_ms = 10_000;
    cfg_b.heartbeat_interval_ms = 10_000;
    let (clock, bus, mut conn_a, mut conn_b) = make_pair_with_configs(cfg_a, cfg_b);
    establish(&mut conn_a, &mut conn_b);

    clock.advance(100);
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a.process().unwrap();

    clock.advance(400);
    conn_a.send_packet(PacketType::Data, b"timed").unwrap();
    conn_b.process().unwrap();

    // CTSPDU=100 is received at Tlocal=500, so Trtd=400 and Ti=1600.
    clock.advance(1_599);
    conn_b.process().unwrap();
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);

    clock.advance(1);
    assert_eq!(
        conn_b.process(),
        Err(crate::core::error::ConnectionError::SafetyTimeout)
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);
    let disconnect = bus
        .borrow_mut()
        .b_to_a
        .pop_back()
        .expect("Ti expiry must emit DisconnectionRequest");
    assert_eq!(frame_disconnect_reason(&disconnect), 4);
}

#[test]
fn mismatched_confirmed_timestamp_cannot_acknowledge_data() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a.send_packet(PacketType::Data, b"retain").unwrap();
    conn_b.process().unwrap();
    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    {
        let mut shared = bus.borrow_mut();
        let heartbeat = shared
            .b_to_a
            .front_mut()
            .expect("Heartbeat must be queued for confirmed timestamp mutation");
        heartbeat[32..36].copy_from_slice(&1u32.to_le_bytes());
    }

    assert_eq!(conn_a.process(), Ok(()));
    assert_eq!(conn_a.retransmission.count(), 1);
    assert_eq!(conn_a.error_counters.ec_cs, 1);
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
    assert!(bus.borrow().a_to_b.is_empty());
}

#[test]
fn server_open_enters_down_without_sending_connreq() {
    let (_clock, bus, _conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);

    conn_b.connect().unwrap();
    assert_eq!(conn_b.state_machine.current_state, RastaState::Down);
    assert!(bus.borrow().b_to_a.is_empty());
}

#[test]
fn server_commits_start_only_after_connresp_is_sent() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    conn_b.connect().unwrap();
    conn_a.connect().unwrap();
    bus.borrow_mut().fail_next_b_to_a_send = true;

    assert_eq!(
        conn_b.process(),
        Err(crate::core::error::ConnectionError::Transport(
            TransportError::SendFailed
        ))
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Down);
    assert!(bus.borrow().b_to_a.is_empty());
}

#[test]
fn closed_server_ignores_connreq_until_open_service() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    conn_a.connect().unwrap();

    assert_eq!(conn_b.process(), Ok(()));
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);
    assert!(bus.borrow().b_to_a.is_empty());
}

#[test]
fn retransmission_request_confirms_timestamp_of_last_in_sequence_packet() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    clock.advance(10);
    bus.borrow_mut().drop_pdu_type = Some(PacketType::Data);
    conn_a.send_packet(PacketType::Data, b"lost").unwrap();
    clock.advance(20);
    conn_a.send_packet(PacketType::Data, b"later").unwrap();
    conn_b.process().unwrap();

    clock.advance(101);
    conn_b.process().unwrap();
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRequested
    );
    conn_a
        .process()
        .expect("RetrReq must carry CTSPDU for its in-sequence CSPDU");

    for _ in 0..4 {
        conn_b.process().unwrap();
    }
    let mut output = [0u8; 16];
    let first = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..first], b"lost");
    let second = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..second], b"later");
}

#[test]
fn retransmission_skips_control_sequence_gaps_between_retained_data() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a.send_packet(PacketType::Data, b"first").unwrap();
    conn_b.process().unwrap();
    clock.advance(10);
    bus.borrow_mut().drop_pdu_type = Some(PacketType::Heartbeat);
    conn_a.send_packet(PacketType::Heartbeat, &[]).unwrap();
    clock.advance(10);
    conn_a.send_packet(PacketType::Data, b"second").unwrap();
    conn_b.process().unwrap();

    clock.advance(101);
    conn_b.process().unwrap();
    conn_a
        .process()
        .expect("a retained Data after a lost Heartbeat remains retransmittable");

    let types: Vec<PacketType> = bus
        .borrow()
        .a_to_b
        .iter()
        .map(|frame| frame_type(frame))
        .collect();
    assert_eq!(
        types,
        vec![
            PacketType::RetransmissionResponse,
            PacketType::RetransmittedData,
            PacketType::Heartbeat,
        ]
    );
    for _ in 0..3 {
        conn_b.process().unwrap();
    }

    let mut output = [0u8; 16];
    let first = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..first], b"first");
    let second = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..second], b"second");
}

#[test]
fn a_lost_retransmitted_data_pdu_starts_and_completes_a_second_retransmission() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    bus.borrow_mut().drop_pdu_type = Some(PacketType::Data);
    conn_a.send_packet(PacketType::Data, b"lost-once").unwrap();
    conn_a.send_packet(PacketType::Data, b"next").unwrap();
    conn_b.process().unwrap();
    clock.advance(101);
    conn_b.process().unwrap();

    bus.borrow_mut().drop_pdu_type = Some(PacketType::RetransmittedData);
    conn_a.process().unwrap();
    conn_b.process().unwrap();
    conn_b
        .process()
        .expect("the first post-RetrResp frame starts outer T_SEQ supervision");
    clock.advance(101);
    conn_b
        .process()
        .expect("a gap in RetransmissionRunning must request retransmission again");
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRequested
    );

    conn_a
        .process()
        .expect("newly numbered RetrData must be retained for a repeated request");
    for _ in 0..6 {
        conn_b.process().unwrap();
    }
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);

    let mut output = [0u8; 16];
    let first = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..first], b"lost-once");
    let second = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..second], b"next");
    assert!(!conn_b.has_received_data());
}

#[test]
fn repeated_retrreq_after_a_lost_retrresp_retransmits_the_rekeyed_buffer() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    bus.borrow_mut().drop_pdu_type = Some(PacketType::Data);
    conn_a.send_packet(PacketType::Data, b"first").unwrap();
    conn_a.send_packet(PacketType::Data, b"second").unwrap();
    conn_b.process().unwrap();
    clock.advance(101);
    conn_b.process().unwrap();
    conn_a.process().unwrap();

    // Simulate loss of the complete first RetrResp/RetrData/HB response train.
    bus.borrow_mut().a_to_b.clear();
    conn_b
        .send_packet(PacketType::RetransmissionRequest, &[])
        .unwrap();
    conn_a
        .process()
        .expect("a repeated RetrReq must use the re-keyed retained Data");

    conn_b
        .process()
        .expect("the first repeated response frame starts outer T_SEQ supervision");
    clock.advance(101);
    for _ in 0..4 {
        conn_b.process().unwrap();
    }
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
    let mut output = [0u8; 16];
    let first = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..first], b"first");
    let second = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..second], b"second");
    assert!(!conn_b.has_received_data());
}

#[test]
fn simultaneous_retransmission_requests_are_served_while_both_peers_keep_waiting() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a.send_packet(PacketType::Data, b"a-missing").unwrap();
    conn_a.send_packet(PacketType::Data, b"a-next").unwrap();
    conn_b.send_packet(PacketType::Data, b"b-missing").unwrap();
    conn_b.send_packet(PacketType::Data, b"b-next").unwrap();
    {
        let mut shared = bus.borrow_mut();
        let a_missing = shared
            .a_to_b
            .iter()
            .position(|frame| frame_type(frame) == PacketType::Data)
            .expect("A's first Data PDU must be queued");
        shared.a_to_b.remove(a_missing);
        let b_missing = shared
            .b_to_a
            .iter()
            .position(|frame| frame_type(frame) == PacketType::Data)
            .expect("B's first Data PDU must be queued");
        shared.b_to_a.remove(b_missing);
    }

    conn_a.process().unwrap();
    conn_b.process().unwrap();
    clock.advance(101);
    conn_a.process().unwrap();
    conn_b.process().unwrap();
    assert_eq!(
        conn_a.state_machine.current_state,
        RastaState::RetransmissionRequested
    );
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRequested
    );

    conn_a
        .process()
        .expect("A must serve B's RetrReq without abandoning its own request");
    conn_b
        .process()
        .expect("B must serve A's RetrReq without abandoning its own request");
    assert_eq!(
        conn_a.state_machine.current_state,
        RastaState::RetransmissionRequested
    );
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRequested
    );

    for _ in 0..8 {
        conn_a.process().unwrap();
        conn_b.process().unwrap();
    }
    assert_eq!(conn_a.state_machine.current_state, RastaState::Up);
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);

    let mut output = [0u8; 16];
    for expected in [b"b-missing".as_slice(), b"b-next".as_slice()] {
        let length = conn_a.receive_data(&mut output).unwrap();
        assert_eq!(&output[..length], expected);
    }
    assert!(!conn_a.has_received_data());
    for expected in [b"a-missing".as_slice(), b"a-next".as_slice()] {
        let length = conn_b.receive_data(&mut output).unwrap();
        assert_eq!(&output[..length], expected);
    }
    assert!(!conn_b.has_received_data());
}

#[test]
fn heartbeat_interval_does_not_abort_connection_setup_before_tmax() {
    let (clock, _bus, mut conn_a, _conn_b) = make_pair(SafetyCodeMode::None);
    conn_a.connect().unwrap();
    clock.advance(600);

    conn_a
        .process()
        .expect("T_H schedules Up-state Heartbeats; it is not a setup timeout");
    assert_eq!(conn_a.state_machine.current_state, RastaState::Start);
}

#[test]
fn failed_retrreq_send_keeps_gap_pending_and_retries_without_disconnect() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    bus.borrow_mut().drop_pdu_type = Some(PacketType::Data);
    conn_a.send_packet(PacketType::Data, b"lost").unwrap();
    conn_a.send_packet(PacketType::Data, b"ahead").unwrap();
    conn_b.process().unwrap();
    clock.advance(101);
    bus.borrow_mut().fail_next_b_to_a_send = true;

    assert_eq!(
        conn_b.process(),
        Err(crate::core::error::ConnectionError::Transport(
            TransportError::SendFailed
        ))
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
    assert!(bus.borrow().b_to_a.is_empty());

    conn_b
        .process()
        .expect("the pending request must retry on the next poll");
    assert_eq!(
        conn_b.state_machine.current_state,
        RastaState::RetransmissionRequested
    );
    assert_eq!(
        frame_type(
            bus.borrow()
                .b_to_a
                .front()
                .expect("the successful retry must put RetrReq on the wire")
        ),
        PacketType::RetransmissionRequest
    );
}

#[test]
fn disconnection_request_is_accepted_even_after_a_sequence_gap() {
    let (clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    bus.borrow_mut().drop_pdu_type = Some(PacketType::Data);
    conn_a
        .send_packet(PacketType::Data, b"lost-before-close")
        .unwrap();
    conn_a.disconnect().unwrap();

    conn_b.process().unwrap();
    clock.advance(101);
    conn_b.process().unwrap();
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);
    assert_eq!(
        conn_b
            .last_disconnection_received
            .expect("DiscReq payload must be decoded")
            .reason
            .to_wire(),
        0
    );
}

#[test]
fn deferred_data_waits_for_application_capacity_without_advancing_or_loss() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    for index in 0..7 {
        let payload = format!("seed-{index}");
        conn_a
            .send_packet(PacketType::Data, payload.as_bytes())
            .unwrap();
        conn_b.process().unwrap();
    }

    bus.borrow_mut().delay_next = true;
    conn_a.send_packet(PacketType::Data, b"missing").unwrap();
    conn_a.send_packet(PacketType::Data, b"deferred").unwrap();
    conn_b.process().unwrap();

    let delayed = bus
        .borrow_mut()
        .delayed_pkt
        .take()
        .expect("the missing packet must be held by the deterministic bus");
    bus.borrow_mut().a_to_b.push_front(delayed);
    conn_b
        .process()
        .expect("deferred data must stay owned when the application queue fills");

    let mut output = [0u8; 32];
    let first = conn_b.receive_data(&mut output).unwrap();
    assert_eq!(&output[..first], b"seed-0");
    conn_b
        .process()
        .expect("free capacity must allow the expected deferred packet to commit");

    for expected in [
        "seed-1", "seed-2", "seed-3", "seed-4", "seed-5", "seed-6", "missing", "deferred",
    ] {
        let length = conn_b.receive_data(&mut output).unwrap();
        assert_eq!(&output[..length], expected.as_bytes());
    }
    assert!(!conn_b.has_received_data());
}

#[test]
fn pdu_without_new_ctspdu_does_not_rewind_adaptive_ti() {
    let (mut cfg_a, mut cfg_b) = make_configs(SafetyCodeMode::None);
    cfg_a.t_seq = 3_000;
    cfg_b.t_seq = 3_000;
    let (clock, bus, mut conn_a, mut conn_b) = make_pair_with_configs(cfg_a, cfg_b);
    establish(&mut conn_a, &mut conn_b);

    bus.borrow_mut().delay_next = true;
    conn_a.send_packet(PacketType::Data, b"expected").unwrap();
    conn_a.send_packet(PacketType::Data, b"deferred").unwrap();
    conn_b
        .process()
        .expect("the out-of-order PDU must be retained by T_SEQ");

    clock.advance(1_900);
    let delayed = bus
        .borrow_mut()
        .delayed_pkt
        .take()
        .expect("the expected PDU must still be held by the bus");
    bus.borrow_mut().a_to_b.push_front(delayed);
    conn_b
        .process()
        .expect("the expected and deferred PDUs must drain in sequence");
    conn_b
        .process()
        .expect("the contiguous outer PDU must drain without another T_SEQ wait");

    clock.advance(101);
    assert_eq!(
        conn_b.process(),
        Err(crate::core::error::ConnectionError::SafetyTimeout),
        "TSPDU is from an unsynchronised peer clock; only a newer CTSPDU rewinds Ti"
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);
    let disconnect = bus
        .borrow_mut()
        .b_to_a
        .pop_back()
        .expect("Ti expiry must emit DisconnectionRequest");
    assert_eq!(frame_disconnect_reason(&disconnect), 4);

    let mut output = [0u8; 16];
    for expected in [b"expected".as_slice(), b"deferred".as_slice()] {
        let length = conn_b.receive_data(&mut output).unwrap();
        assert_eq!(&output[..length], expected);
    }
}

#[test]
fn send_data_service_outside_up_uses_reason_five() {
    let (_clock, bus, mut conn_a, _conn_b) = make_pair(SafetyCodeMode::None);
    conn_a.connect().unwrap();
    bus.borrow_mut().a_to_b.clear();

    assert_eq!(
        conn_a.send_packet(PacketType::Data, b"not allowed in Start"),
        Err(crate::core::error::ConnectionError::StateTransitionInvalid)
    );
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
    let disconnect = bus
        .borrow_mut()
        .a_to_b
        .pop_front()
        .expect("invalid SendData service must emit DisconnectionRequest");
    assert_eq!(frame_disconnect_reason(&disconnect), 5);
}

#[test]
fn confirmation_history_never_overwrites_an_unconfirmed_timestamp() {
    let (_clock, _bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a.process().unwrap();

    conn_a.send_packet(PacketType::Heartbeat, &[]).unwrap();
    let first_unconfirmed = conn_a.sequence.next_tx_value().wrapping_sub(1);
    conn_b.process().unwrap();
    // Fill the negotiated all-PDU allowance. The larger internal history is
    // deliberately unreachable without peer confirmation.
    for _ in 1..usize::from(conn_a.remote_send_window()) {
        conn_a.send_packet(PacketType::Heartbeat, &[]).unwrap();
    }
    assert_eq!(
        conn_a.send_packet(PacketType::Heartbeat, &[]),
        Err(crate::core::error::ConnectionError::BufferFull)
    );

    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    conn_a
        .process()
        .expect("a delayed but outstanding CSPDU/CTSPDU must remain verifiable");
    assert_eq!(conn_a.confirmed_by_peer(), first_unconfirmed);
    conn_a.send_packet(PacketType::Heartbeat, &[]).unwrap();
}

#[test]
fn heartbeat_history_backpressure_waits_for_tmax_instead_of_aborting_processing() {
    let (mut cfg_a, mut cfg_b) = make_configs(SafetyCodeMode::None);
    cfg_a.t_max = 100;
    cfg_b.t_max = 100;
    cfg_a.heartbeat_interval_ms = 1;
    cfg_b.heartbeat_interval_ms = 1;
    let (clock, bus, mut conn_a, mut conn_b) = make_pair_with_configs(cfg_a, cfg_b);
    establish(&mut conn_a, &mut conn_b);

    for _ in 0..99 {
        clock.advance(1);
        conn_a
            .process()
            .expect("history backpressure must not abort receive supervision");
    }
    let snt_before_timeout = conn_a.sequence.next_tx_value();
    let queued_before_timeout = bus.borrow().a_to_b.len();
    clock.advance(1);
    assert_eq!(
        conn_a.process(),
        Err(crate::core::error::ConnectionError::BufferFull),
        "the timeout is detected, but rule 1 forbids an additional DiscReq"
    );
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
    assert_eq!(conn_a.error_counters.timeout_disconnects, 1);
    assert_eq!(conn_a.sequence.next_tx_value(), snt_before_timeout);
    assert_eq!(bus.borrow().a_to_b.len(), queued_before_timeout);
    assert!(
        bus.borrow()
            .a_to_b
            .iter()
            .all(|frame| frame_type(frame) == PacketType::Heartbeat),
        "flow-control exhaustion must not put a forbidden DiscReq on the wire"
    );
}

#[test]
fn connreq_received_in_start_is_rejected_with_reason_two() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    conn_a.connect().unwrap();
    assert_eq!(conn_a.state_machine.current_state, RastaState::Start);
    conn_b
        .connect()
        .expect("wire-injection peer must own an open redundancy channel");

    conn_b
        .send_packet(PacketType::ConnectionRequest, &valid_connection_payload())
        .unwrap();
    assert_eq!(
        conn_a.process(),
        Err(crate::core::error::ConnectionError::ProtocolViolation)
    );
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
    let disconnect = bus
        .borrow_mut()
        .a_to_b
        .pop_back()
        .expect("ConnReq in Start must emit DisconnectionRequest");
    assert_eq!(frame_disconnect_reason(&disconnect), 2);
}

#[test]
fn client_start_rejects_heartbeat_before_connresp_with_reason_two() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    conn_a.connect().unwrap();
    conn_b
        .connect()
        .expect("wire-injection peer must own an open redundancy channel");

    conn_b.send_packet(PacketType::Heartbeat, &[]).unwrap();
    {
        let mut shared = bus.borrow_mut();
        let heartbeat = shared
            .b_to_a
            .front_mut()
            .expect("injected Heartbeat must be queued");
        heartbeat[20..24].copy_from_slice(&0u32.to_le_bytes());
        heartbeat[24..28].copy_from_slice(&100u32.to_le_bytes());
    }
    assert_eq!(
        conn_a.process(),
        Err(crate::core::error::ConnectionError::ProtocolViolation)
    );
    assert_eq!(conn_a.state_machine.current_state, RastaState::Closed);
    let disconnect = bus
        .borrow_mut()
        .a_to_b
        .pop_back()
        .expect("Heartbeat in client Start must emit DisconnectionRequest");
    assert_eq!(frame_disconnect_reason(&disconnect), 2);
}

#[test]
fn server_start_rejects_connresp_with_reason_two() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    conn_b.connect().unwrap();
    conn_a.connect().unwrap();
    conn_b.process().unwrap();
    assert_eq!(conn_b.state_machine.current_state, RastaState::Start);

    conn_a
        .send_packet(PacketType::ConnectionResponse, &valid_connection_payload())
        .unwrap();
    {
        let mut shared = bus.borrow_mut();
        let response = shared
            .a_to_b
            .front_mut()
            .expect("injected ConnResp must be queued");
        response[24..28].copy_from_slice(&500u32.to_le_bytes());
    }
    assert_eq!(
        conn_b.process(),
        Err(crate::core::error::ConnectionError::ProtocolViolation)
    );
    assert_eq!(conn_b.state_machine.current_state, RastaState::Closed);
    let disconnect = bus
        .borrow_mut()
        .b_to_a
        .pop_back()
        .expect("ConnResp in server Start must emit DisconnectionRequest");
    assert_eq!(frame_disconnect_reason(&disconnect), 2);
}

#[test]
fn invalid_retrreq_cspdu_is_rejected_and_counted() {
    let (_clock, bus, mut conn_a, mut conn_b) = make_pair(SafetyCodeMode::None);
    establish(&mut conn_a, &mut conn_b);

    conn_a
        .send_packet(PacketType::RetransmissionRequest, &[])
        .unwrap();

    {
        let mut shared = bus.borrow_mut();
        let request = shared.a_to_b.front_mut().expect("RetrReq must be queued");
        let invalid = frame_cspdu(request).wrapping_add(1);
        // The CSPDU occupies bytes 24..28 of the outer frame (8-byte redundancy
        // header + SR offset 16), which is exactly where `frame_cspdu` reads it.
        request[24..28].copy_from_slice(&invalid.to_le_bytes());
    }

    assert_eq!(conn_b.process(), Ok(()));
    assert_eq!(conn_b.state_machine.current_state, RastaState::Up);
    assert_eq!(conn_b.error_counters.ec_cs, 1);
}
