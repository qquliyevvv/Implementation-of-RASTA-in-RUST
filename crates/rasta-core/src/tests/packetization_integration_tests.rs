//! End-to-end application packetization through the serialized redundancy path.

use crate::application::api::{ConnectionStatus, PacketizingIndicator, RastaService};
use crate::core::config::{
    MAX_DIAGNOSTIC_WINDOW, NetworkId, ProjectConfig, RastaConfig, RedundancyConfig,
    TransportChannelSet,
};
use crate::core::error::ConnectionError;
use crate::core::message_type::PacketType;
use crate::core::pdu::Packet;
use crate::core::safety_code::SafetyCodeConfig;
use crate::core::state_machine::RastaState;
use rasta_platform::{ChannelId, Clock, Timer, Transport, TransportError};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::vec::Vec;

#[derive(Clone)]
struct TestClock(Rc<RefCell<u32>>);

impl TestClock {
    fn new() -> Self {
        Self(Rc::new(RefCell::new(0)))
    }

    fn set(&self, value: u32) {
        *self.0.borrow_mut() = value;
    }

    fn advance(&self, value: u32) {
        let next = self.now_ms().wrapping_add(value);
        self.set(next);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u32 {
        *self.0.borrow()
    }
}

struct TestTimer {
    clock: TestClock,
    started_at: u32,
    duration: u32,
    running: bool,
}

impl TestTimer {
    fn new(clock: TestClock) -> Self {
        Self {
            clock,
            started_at: 0,
            duration: 0,
            running: false,
        }
    }
}

impl Timer for TestTimer {
    fn start(&mut self, duration_ms: u32) {
        self.started_at = self.clock.now_ms();
        self.duration = duration_ms;
        self.running = true;
    }

    fn expired(&self) -> bool {
        self.running && self.clock.now_ms().wrapping_sub(self.started_at) >= self.duration
    }

    fn stop(&mut self) {
        self.running = false;
    }
}

#[derive(Default)]
struct TestBus {
    a_to_b: VecDeque<Vec<u8>>,
    b_to_a: VecDeque<Vec<u8>>,
    a_attempts: Vec<Vec<u8>>,
    b_attempts: Vec<Vec<u8>>,
    fail_next_a_send: bool,
    fail_next_b_send: bool,
}

struct BusTransport {
    bus: Rc<RefCell<TestBus>>,
    is_a: bool,
}

impl Transport for BusTransport {
    fn is_enabled(&self) -> bool {
        true
    }

    fn channel_id(&self) -> ChannelId {
        ChannelId::new(1).expect("test channel id is valid")
    }

    fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        let mut bus = self.bus.borrow_mut();
        if self.is_a {
            bus.a_attempts.push(data.to_vec());
            if bus.fail_next_a_send {
                bus.fail_next_a_send = false;
                return Err(TransportError::SendFailed);
            }
            bus.a_to_b.push_back(data.to_vec());
        } else {
            bus.b_attempts.push(data.to_vec());
            if bus.fail_next_b_send {
                bus.fail_next_b_send = false;
                return Err(TransportError::SendFailed);
            }
            bus.b_to_a.push_back(data.to_vec());
        }
        Ok(())
    }

    fn receive(&mut self, output: &mut [u8]) -> Result<usize, TransportError> {
        let mut bus = self.bus.borrow_mut();
        let queue = if self.is_a {
            &mut bus.b_to_a
        } else {
            &mut bus.a_to_b
        };
        let Some(frame) = queue.pop_front() else {
            return Ok(0);
        };
        let destination = output
            .get_mut(..frame.len())
            .ok_or(TransportError::BufferTooSmall)?;
        destination.copy_from_slice(&frame);
        Ok(frame.len())
    }
}

struct DisabledTransport;

impl Transport for DisabledTransport {
    fn is_enabled(&self) -> bool {
        false
    }

    fn channel_id(&self) -> ChannelId {
        ChannelId::UNSPECIFIED
    }

    fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::SendFailed)
    }

    fn receive(&mut self, _output: &mut [u8]) -> Result<usize, TransportError> {
        Ok(0)
    }
}

type TestService = RastaService<BusTransport, DisabledTransport, TestTimer, TestClock>;

fn config(sender_id: u32, remote_id: u32, initial_seq: u32, n_send_max: u16) -> RastaConfig {
    RastaConfig {
        sender_id,
        remote_id,
        safety_code: SafetyCodeConfig::default(),
        redundancy: RedundancyConfig::default(),
        t_max: 2_000,
        initial_seq,
        heartbeat_interval_ms: 500,
        n_send_max,
        t_seq: 100,
    }
}

fn service(
    bus: Rc<RefCell<TestBus>>,
    clock: TestClock,
    is_a: bool,
    n_max_packet: u16,
) -> TestService {
    let initial_seq = if is_a { 100 } else { 500 };
    service_with_flow(bus, clock, is_a, n_max_packet, 9, 10, initial_seq)
}

fn service_with_flow(
    bus: Rc<RefCell<TestBus>>,
    clock: TestClock,
    is_a: bool,
    n_max_packet: u16,
    mwa: u16,
    n_send_max: u16,
    initial_seq: u32,
) -> TestService {
    let (sender_id, remote_id) = if is_a {
        (0x1111, 0x2222)
    } else {
        (0x2222, 0x1111)
    };
    let project = ProjectConfig::try_new(
        NetworkId::new(77),
        config(sender_id, remote_id, initial_seq, n_send_max),
        mwa,
        n_max_packet,
        MAX_DIAGNOSTIC_WINDOW,
        TransportChannelSet::try_new(&[ChannelId::new(1).expect("test channel id is valid")])
            .expect("one channel is valid"),
    )
    .expect("test project is valid");
    RastaService::try_new_project(
        BusTransport { bus, is_a },
        DisabledTransport,
        TestTimer::new(clock.clone()),
        clock,
        project,
    )
    .expect("test service is valid")
}

fn pair(n_max_packet: u16) -> (TestClock, Rc<RefCell<TestBus>>, TestService, TestService) {
    let clock = TestClock::new();
    let bus = Rc::new(RefCell::new(TestBus::default()));
    let client = service(bus.clone(), clock.clone(), true, n_max_packet);
    let server = service(bus.clone(), clock.clone(), false, n_max_packet);
    (clock, bus, client, server)
}

fn flow_pair(
    mwa: u16,
    n_send_max: u16,
    client_initial_seq: u32,
) -> (TestClock, Rc<RefCell<TestBus>>, TestService, TestService) {
    let clock = TestClock::new();
    let bus = Rc::new(RefCell::new(TestBus::default()));
    let client = service_with_flow(
        bus.clone(),
        clock.clone(),
        true,
        4,
        mwa,
        n_send_max,
        client_initial_seq,
    );
    let server = service_with_flow(bus.clone(), clock.clone(), false, 4, mwa, n_send_max, 500);
    (clock, bus, client, server)
}

fn establish(client: &mut TestService, server: &mut TestService) {
    server.open_connection().expect("server opens into Down");
    client.open_connection().expect("client sends ConnReq");
    server.poll().expect("server accepts ConnReq");
    client.poll().expect("client accepts ConnResp");
    server.poll().expect("server accepts setup Heartbeat");
    assert_eq!(client.status(), ConnectionStatus::Up);
    assert_eq!(server.status(), ConnectionStatus::Up);
}

fn parse_outer_frame(frame: &[u8]) -> Packet {
    let inner = frame
        .get(8..)
        .expect("captured frame contains the redundancy header");
    Packet::parse(inner, &SafetyCodeConfig::default()).expect("captured SR PDU is valid")
}

fn queued_data_packets(bus: &Rc<RefCell<TestBus>>) -> Vec<Packet> {
    bus.borrow()
        .a_to_b
        .iter()
        .map(|frame| parse_outer_frame(frame))
        .filter(|packet| packet.packet_type == PacketType::Data)
        .collect()
}

fn queued_b_to_a_packets(bus: &Rc<RefCell<TestBus>>) -> Vec<Packet> {
    bus.borrow()
        .b_to_a
        .iter()
        .map(|frame| parse_outer_frame(frame))
        .collect()
}

fn poll_all_b_to_a(service: &mut TestService, bus: &Rc<RefCell<TestBus>>) {
    while !bus.borrow().b_to_a.is_empty() {
        service.poll().expect("queued peer PDU is processed");
    }
}

fn confirm_client_setup_heartbeat(
    client: &mut TestService,
    server: &mut TestService,
    bus: &Rc<RefCell<TestBus>>,
) {
    server
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .expect("peer confirmation is sent through redundancy");
    assert_eq!(queued_b_to_a_packets(bus).len(), 1);
    client.poll().expect("setup Heartbeat is confirmed");
    assert!(bus.borrow().b_to_a.is_empty());
}

fn receive_message(service: &mut TestService) -> Vec<u8> {
    let mut output = [0u8; 256];
    let length = service
        .receive_data(&mut output)
        .expect("application message is queued");
    output[..length].to_vec()
}

#[test]
fn two_messages_share_one_data_pdu_and_are_delivered_in_order() {
    let (_clock, bus, mut client, mut server) = pair(4);
    establish(&mut client, &mut server);

    client
        .send_data_with_indicator(b"first", PacketizingIndicator::MoreDataFollows)
        .unwrap();
    assert!(queued_data_packets(&bus).is_empty());
    assert_eq!(client.connection_state().local_buffer_used, 1);

    client
        .send_data_with_indicator(b"second", PacketizingIndicator::Complete)
        .unwrap();
    let packets = queued_data_packets(&bus);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].payload_len, 15);

    server.poll().unwrap();
    assert_eq!(receive_message(&mut server), b"first");
    assert_eq!(receive_message(&mut server), b"second");
    assert!(!server.has_received_data());
}

#[test]
fn nmax_and_th_flush_data_without_an_intervening_heartbeat() {
    let (clock, bus, mut client, mut server) = pair(2);
    establish(&mut client, &mut server);

    client
        .send_data_with_indicator(b"one", PacketizingIndicator::MoreDataFollows)
        .unwrap();
    client
        .send_data_with_indicator(b"two", PacketizingIndicator::MoreDataFollows)
        .unwrap();
    assert_eq!(queued_data_packets(&bus).len(), 1);
    server.poll().unwrap();
    assert_eq!(receive_message(&mut server), b"one");
    assert_eq!(receive_message(&mut server), b"two");

    client
        .send_data_with_indicator(b"due-at-th", PacketizingIndicator::MoreDataFollows)
        .unwrap();
    clock.advance(500);
    client.poll().unwrap();
    let queued = bus.borrow();
    let packet_types: Vec<PacketType> = queued
        .a_to_b
        .iter()
        .map(|frame| parse_outer_frame(frame).packet_type)
        .collect();
    assert_eq!(packet_types, [PacketType::Data]);
}

#[test]
fn oldest_adoption_ctspdu_is_used_after_a_later_peer_timestamp() {
    let (clock, bus, mut client, mut server) = pair(4);
    establish(&mut client, &mut server);

    clock.set(10);
    server
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    client.poll().unwrap();
    client
        .send_data_with_indicator(b"oldest", PacketizingIndicator::MoreDataFollows)
        .unwrap();

    clock.set(20);
    server
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    client.poll().unwrap();
    client
        .send_data_with_indicator(b"newer", PacketizingIndicator::Complete)
        .unwrap();

    let packets = queued_data_packets(&bus);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].confirmed_timestamp, 10);
}

#[test]
fn failed_send_is_retried_from_the_identical_retained_batch() {
    let (clock, bus, mut client, mut server) = pair(4);
    establish(&mut client, &mut server);
    clock.set(123);
    bus.borrow_mut().fail_next_a_send = true;

    assert_eq!(
        client.send_data(b"retry-me"),
        Err(ConnectionError::Transport(TransportError::SendFailed))
    );
    assert_eq!(client.connection_state().local_buffer_used, 1);
    let failed = {
        let bus = bus.borrow();
        parse_outer_frame(bus.a_attempts.last().expect("failed frame was attempted"))
    };

    clock.set(321);
    client.poll().unwrap();
    let retried = queued_data_packets(&bus)
        .pop()
        .expect("poll retries retained Data");
    assert_eq!(retried.sequence_number, failed.sequence_number);
    assert_eq!(retried.confirmed_timestamp, failed.confirmed_timestamp);
    assert_eq!(
        retried.payload.get(..retried.payload_len),
        failed.payload.get(..failed.payload_len)
    );

    server.poll().unwrap();
    assert_eq!(receive_message(&mut server), b"retry-me");
    assert!(!server.has_received_data());
}

#[test]
fn capacity_rollover_flushes_current_batch_then_adopts_new_message() {
    let (_clock, bus, mut client, mut server) = pair(8);
    establish(&mut client, &mut server);
    let first = [0x11; 200];
    let second = [0x22; 100];

    client
        .send_data_with_indicator(&first, PacketizingIndicator::MoreDataFollows)
        .unwrap();
    client
        .send_data_with_indicator(&second, PacketizingIndicator::MoreDataFollows)
        .unwrap();
    assert_eq!(queued_data_packets(&bus).len(), 1);
    assert_eq!(client.connection_state().local_buffer_used, 2);
    client.send_data(b"tail").unwrap();
    assert_eq!(queued_data_packets(&bus).len(), 2);

    server.poll().unwrap();
    server.poll().unwrap();
    assert_eq!(receive_message(&mut server), first);
    assert_eq!(receive_message(&mut server), second);
    assert_eq!(receive_message(&mut server), b"tail");
}

#[test]
fn exact_payload_boundary_and_receive_backpressure_are_atomic() {
    let (_clock, bus, mut client, mut server) = pair(2);
    establish(&mut client, &mut server);
    let exact = [0x5a; 254];
    client.send_data(&exact).unwrap();
    let exact_packet = queued_data_packets(&bus)
        .pop()
        .expect("exact-boundary Data is sent");
    assert_eq!(exact_packet.payload_len, 256);
    server.poll().unwrap();
    let mut too_small = [0u8; 253];
    assert_eq!(
        server.receive_data(&mut too_small),
        Err(ConnectionError::OutputTooSmall)
    );
    assert_eq!(receive_message(&mut server), exact);

    for value in 0u8..7 {
        client.send_data(&[value]).unwrap();
        server.poll().unwrap();
    }
    client
        .send_data_with_indicator(b"packed-a", PacketizingIndicator::MoreDataFollows)
        .unwrap();
    client
        .send_data_with_indicator(b"packed-b", PacketizingIndicator::Complete)
        .unwrap();
    assert_eq!(server.poll(), Err(ConnectionError::ReceiveQueueFull));

    for value in 0u8..7 {
        assert_eq!(receive_message(&mut server), [value]);
    }
    assert!(!server.has_received_data());
}

#[test]
fn close_and_reconnect_discard_an_unfinished_batch() {
    let (_clock, _bus, mut client, mut server) = pair(4);
    establish(&mut client, &mut server);
    server
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    client.poll().unwrap();
    assert_eq!(
        client
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        1
    );
    client
        .send_data_with_indicator(b"discard-on-close", PacketizingIndicator::MoreDataFollows)
        .unwrap();
    assert_eq!(client.connection_state().local_buffer_used, 1);

    client.close_connection().unwrap();
    assert_eq!(client.status(), ConnectionStatus::Closed);
    assert_eq!(client.connection_state().local_buffer_used, 0);
    assert_eq!(
        client
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        0
    );
    assert!(!client.get_connection().mwa_confirmation_due());
    assert_eq!(client.connection_state().peer_window_remaining, 16);
    server.poll().unwrap();
    assert_eq!(server.status(), ConnectionStatus::Closed);

    establish(&mut client, &mut server);
    assert_eq!(
        client
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        0
    );
    assert!(!client.get_connection().mwa_confirmation_due());
    assert_eq!(client.connection_state().peer_window_remaining, 9);
    client.send_data(b"fresh-session").unwrap();
    server.poll().unwrap();
    assert_eq!(receive_message(&mut server), b"fresh-session");
    assert!(!server.has_received_data());
}

#[test]
fn every_unconfirmed_sr_pdu_consumes_the_peer_window_and_confirmation_releases_it() {
    let (_clock, bus, mut client, mut server) = flow_pair(5, 6, 100);
    establish(&mut client, &mut server);
    confirm_client_setup_heartbeat(&mut client, &mut server, &bus);
    assert_eq!(client.connection_state().peer_window_remaining, 6);

    for _ in 0..6 {
        client
            .get_connection_mut()
            .send_packet(PacketType::Heartbeat, &[])
            .expect("each available all-PDU allowance is usable");
    }
    assert_eq!(client.connection_state().peer_window_remaining, 0);
    let sequence_at_exhaustion = client.get_connection().sequence.next_tx_value();
    let attempts_at_exhaustion = bus.borrow().a_attempts.len();
    assert_eq!(
        client
            .get_connection_mut()
            .send_packet(PacketType::Heartbeat, &[]),
        Err(ConnectionError::BufferFull)
    );
    assert_eq!(
        client.get_connection().sequence.next_tx_value(),
        sequence_at_exhaustion,
        "an exhausted allowance must not consume SNT"
    );
    assert_eq!(
        bus.borrow().a_attempts.len(),
        attempts_at_exhaustion,
        "an exhausted allowance must not report or attempt a send"
    );

    for _ in 0..6 {
        server.poll().expect("peer accepts the queued Heartbeat");
    }
    assert_eq!(
        queued_b_to_a_packets(&bus)
            .iter()
            .map(|packet| packet.packet_type)
            .collect::<Vec<_>>(),
        [PacketType::Heartbeat]
    );
    server
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .expect("final advancing confirmation is sent");
    poll_all_b_to_a(&mut client, &bus);
    assert_eq!(client.connection_state().peer_window_remaining, 6);
}

#[test]
fn mwa_emits_once_at_the_exact_boundary_and_restarts_after_confirmation() {
    let (_clock, bus, mut client, mut server) = flow_pair(3, 6, 100);
    establish(&mut client, &mut server);
    confirm_client_setup_heartbeat(&mut client, &mut server, &bus);
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        0
    );

    for expected in 1..=2 {
        client
            .get_connection_mut()
            .send_packet(PacketType::Heartbeat, &[])
            .unwrap();
        server.poll().unwrap();
        assert_eq!(
            server
                .get_connection()
                .incoming_without_acknowledgement_for_test(),
            expected
        );
        assert!(bus.borrow().b_to_a.is_empty());
    }

    client
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    server.poll().unwrap();
    assert_eq!(
        queued_b_to_a_packets(&bus)
            .iter()
            .map(|packet| packet.packet_type)
            .collect::<Vec<_>>(),
        [PacketType::Heartbeat]
    );
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        0
    );
    assert!(!server.get_connection().mwa_confirmation_due());

    client.poll().unwrap();
    client
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    server.poll().unwrap();
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        1
    );
    assert!(bus.borrow().b_to_a.is_empty());
}

#[test]
fn a_packed_data_pdu_counts_once_toward_mwa() {
    let (_clock, bus, mut client, mut server) = flow_pair(2, 6, 100);
    establish(&mut client, &mut server);
    confirm_client_setup_heartbeat(&mut client, &mut server, &bus);

    client
        .send_data_with_indicator(b"packed-one", PacketizingIndicator::MoreDataFollows)
        .unwrap();
    client
        .send_data_with_indicator(b"packed-two", PacketizingIndicator::Complete)
        .unwrap();
    assert_eq!(queued_data_packets(&bus).len(), 1);
    server.poll().unwrap();
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        1
    );
    assert!(bus.borrow().b_to_a.is_empty());

    client.send_data(b"second-pdu").unwrap();
    server.poll().unwrap();
    assert_eq!(
        queued_b_to_a_packets(&bus)
            .iter()
            .map(|packet| packet.packet_type)
            .collect::<Vec<_>>(),
        [PacketType::Heartbeat]
    );
    assert_eq!(receive_message(&mut server), b"packed-one");
    assert_eq!(receive_message(&mut server), b"packed-two");
    assert_eq!(receive_message(&mut server), b"second-pdu");
}

#[test]
fn duplicate_rejected_and_table_18_ignored_pdus_do_not_advance_mwa() {
    let (_clock, bus, mut client, mut server) = flow_pair(5, 6, 100);
    establish(&mut client, &mut server);
    confirm_client_setup_heartbeat(&mut client, &mut server, &bus);

    client
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    let duplicate = bus
        .borrow()
        .a_to_b
        .front()
        .expect("Heartbeat is serialized")
        .clone();
    server.poll().unwrap();
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        1
    );

    bus.borrow_mut().a_to_b.push_back(duplicate);
    server.poll().unwrap();
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        1,
        "outer duplicate suppression must not count a second time"
    );

    client
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    {
        let mut bus = bus.borrow_mut();
        let frame = bus.a_to_b.front_mut().expect("fresh frame is queued");
        frame
            .get_mut(12..16)
            .expect("outer header is followed by receiver id")
            .copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    }
    server.poll().unwrap();
    assert_eq!(server.get_connection().error_counters.ec_safety, 1);
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        1,
        "a safety-rejected SR PDU is not regularly accepted"
    );

    server
        .get_connection_mut()
        .force_state_for_test(RastaState::RetransmissionRequested);
    client
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    server.poll().unwrap();
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        1,
        "a Table 18 Ignore action contributes zero"
    );
    assert!(!server.get_connection().mwa_confirmation_due());
    server
        .get_connection_mut()
        .force_state_for_test(RastaState::Up);
}

#[test]
fn pending_data_precedes_mwa_heartbeat_and_a_failed_send_remains_due() {
    let (_clock, bus, mut client, mut server) = flow_pair(2, 6, 100);
    establish(&mut client, &mut server);
    confirm_client_setup_heartbeat(&mut client, &mut server, &bus);

    client
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    server.poll().unwrap();
    server
        .send_data_with_indicator(b"ack-with-data", PacketizingIndicator::MoreDataFollows)
        .unwrap();
    bus.borrow_mut().fail_next_b_send = true;

    client
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    assert_eq!(
        server.poll(),
        Err(ConnectionError::Transport(TransportError::SendFailed))
    );
    assert!(bus.borrow().b_to_a.is_empty());
    assert_eq!(server.connection_state().local_buffer_used, 1);
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        2
    );
    assert!(server.get_connection().mwa_confirmation_due());

    server.poll().expect("the retained Data batch is retried");
    assert_eq!(
        queued_b_to_a_packets(&bus)
            .iter()
            .map(|packet| packet.packet_type)
            .collect::<Vec<_>>(),
        [PacketType::Data],
        "pending application Data is the MWA confirmation"
    );
    assert_eq!(
        server.connection_state().local_buffer_used,
        1,
        "the sent Data PDU remains retransmittable until the client confirms it"
    );
    assert_eq!(
        server
            .get_connection()
            .incoming_without_acknowledgement_for_test(),
        0
    );
    assert!(!server.get_connection().mwa_confirmation_due());
    client.poll().unwrap();
    assert_eq!(receive_message(&mut client), b"ack-with-data");
}

#[test]
fn accepted_retrreq_resets_allowance_for_the_complete_retransmission_train() {
    let (clock, bus, mut client, mut server) = flow_pair(5, 6, 100);
    establish(&mut client, &mut server);
    confirm_client_setup_heartbeat(&mut client, &mut server, &bus);

    for value in 0u8..4 {
        client.send_data(&[value]).unwrap();
    }
    assert_eq!(client.connection_state().peer_window_remaining, 2);
    let lost = bus
        .borrow_mut()
        .a_to_b
        .pop_front()
        .expect("first Data is dropped by the test link");
    assert_eq!(parse_outer_frame(&lost).packet_type, PacketType::Data);

    server.poll().expect("later outer frame is deferred");
    clock.advance(101);
    server
        .poll()
        .expect("T_SEQ recovery sends a serialized RetrReq");
    assert_eq!(
        queued_b_to_a_packets(&bus)
            .iter()
            .map(|packet| packet.packet_type)
            .collect::<Vec<_>>(),
        [PacketType::RetransmissionRequest]
    );

    client
        .poll()
        .expect("accepted RetrReq sends its complete response train");
    let queued_types: Vec<PacketType> = bus
        .borrow()
        .a_to_b
        .iter()
        .map(|frame| parse_outer_frame(frame).packet_type)
        .collect();
    assert!(queued_types.len() >= 6);
    assert_eq!(
        &queued_types[queued_types.len() - 6..],
        [
            PacketType::RetransmissionResponse,
            PacketType::RetransmittedData,
            PacketType::RetransmittedData,
            PacketType::RetransmittedData,
            PacketType::RetransmittedData,
            PacketType::Heartbeat,
        ]
    );
    assert_eq!(client.status(), ConnectionStatus::Up);
    assert_eq!(client.connection_state().peer_window_remaining, 0);
}

#[test]
fn all_pdu_allowance_and_confirmation_release_wrap_sequence_numbers() {
    let (_clock, bus, mut client, mut server) = flow_pair(3, 4, u32::MAX - 3);
    establish(&mut client, &mut server);
    confirm_client_setup_heartbeat(&mut client, &mut server, &bus);

    for _ in 0..4 {
        client
            .get_connection_mut()
            .send_packet(PacketType::Heartbeat, &[])
            .unwrap();
    }
    let sequences: Vec<u32> = bus
        .borrow()
        .a_to_b
        .iter()
        .map(|frame| parse_outer_frame(frame).sequence_number)
        .collect();
    assert_eq!(sequences, [u32::MAX - 1, u32::MAX, 0, 1]);
    assert_eq!(client.connection_state().peer_window_remaining, 0);
    let attempts = bus.borrow().a_attempts.len();
    assert_eq!(
        client
            .get_connection_mut()
            .send_packet(PacketType::Heartbeat, &[]),
        Err(ConnectionError::BufferFull)
    );
    assert_eq!(client.get_connection().sequence.next_tx_value(), 2);
    assert_eq!(bus.borrow().a_attempts.len(), attempts);

    for _ in 0..4 {
        server.poll().unwrap();
    }
    server
        .get_connection_mut()
        .send_packet(PacketType::Heartbeat, &[])
        .unwrap();
    poll_all_b_to_a(&mut client, &bus);
    assert_eq!(client.connection_state().peer_window_remaining, 4);
    assert_eq!(client.get_connection().sequence.next_tx_value(), 2);
}
