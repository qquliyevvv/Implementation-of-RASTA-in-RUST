//! Exhaustive fixtures for DIN 5.6 / Table 18.

use crate::core::disconnection::DisconnectionReason;
use crate::core::state_machine::{
    RastaState, SrAction, SrEvent, SrRole, StateMachine, Table18Decision,
};

const STATES: [RastaState; 6] = [
    RastaState::Closed,
    RastaState::Down,
    RastaState::Start,
    RastaState::Up,
    RastaState::RetransmissionRequested,
    RastaState::RetransmissionRunning,
];

const ROLES: [SrRole; 2] = [SrRole::Client, SrRole::Server];

const EVENTS: [SrEvent; 27] = [
    SrEvent::OpenConnection,
    SrEvent::CloseConnection,
    SrEvent::SendData,
    SrEvent::ConnectionRequest { version_ok: false },
    SrEvent::ConnectionRequest { version_ok: true },
    SrEvent::ConnectionResponse { version_ok: false },
    SrEvent::ConnectionResponse { version_ok: true },
    SrEvent::RetransmissionRequest {
        in_sequence: false,
        data_available: false,
    },
    SrEvent::RetransmissionRequest {
        in_sequence: false,
        data_available: true,
    },
    SrEvent::RetransmissionRequest {
        in_sequence: true,
        data_available: false,
    },
    SrEvent::RetransmissionRequest {
        in_sequence: true,
        data_available: true,
    },
    SrEvent::RetransmissionResponse,
    SrEvent::DisconnectionRequest,
    SrEvent::Heartbeat {
        in_sequence: false,
        confirmed_timestamp_in_sequence: false,
    },
    SrEvent::Heartbeat {
        in_sequence: false,
        confirmed_timestamp_in_sequence: true,
    },
    SrEvent::Heartbeat {
        in_sequence: true,
        confirmed_timestamp_in_sequence: false,
    },
    SrEvent::Heartbeat {
        in_sequence: true,
        confirmed_timestamp_in_sequence: true,
    },
    SrEvent::Data {
        in_sequence: false,
        confirmed_timestamp_in_sequence: false,
    },
    SrEvent::Data {
        in_sequence: false,
        confirmed_timestamp_in_sequence: true,
    },
    SrEvent::Data {
        in_sequence: true,
        confirmed_timestamp_in_sequence: false,
    },
    SrEvent::Data {
        in_sequence: true,
        confirmed_timestamp_in_sequence: true,
    },
    SrEvent::RetransmittedData {
        in_sequence: false,
        confirmed_timestamp_in_sequence: false,
    },
    SrEvent::RetransmittedData {
        in_sequence: false,
        confirmed_timestamp_in_sequence: true,
    },
    SrEvent::RetransmittedData {
        in_sequence: true,
        confirmed_timestamp_in_sequence: false,
    },
    SrEvent::RetransmittedData {
        in_sequence: true,
        confirmed_timestamp_in_sequence: true,
    },
    SrEvent::HeartbeatTimeout,
    SrEvent::IncomingTimeout,
];

fn assert_decision(state: RastaState, role: SrRole, event: SrEvent, expected: Table18Decision) {
    assert_eq!(StateMachine::decide(state, role, event), expected);
}

#[test]
fn every_table_18_condition_cell_has_a_total_decision() {
    let mut visited = 0usize;
    for state in STATES {
        for role in ROLES {
            for event in EVENTS {
                let decision = StateMachine::decide(state, role, event);
                assert!(STATES.contains(&decision.next_state));
                if decision.action == SrAction::SendDisconnection {
                    assert!(decision.reason.is_some());
                    assert_eq!(decision.next_state, RastaState::Closed);
                } else {
                    assert_eq!(decision.reason, None);
                }
                visited += 1;
            }
        }
    }
    assert_eq!(visited, 324);
}

#[test]
fn retransmission_request_cells_match_table_18() {
    use RastaState::{RetransmissionRequested as RetrReq, RetransmissionRunning as RetrRun};

    assert_decision(
        RetrReq,
        SrRole::Client,
        SrEvent::RetransmissionRequest {
            in_sequence: true,
            data_available: true,
        },
        Table18Decision {
            action: SrAction::ServeRetransmission,
            reason: None,
            next_state: RetrReq,
        },
    );
    assert_decision(
        RetrReq,
        SrRole::Client,
        SrEvent::RetransmissionRequest {
            in_sequence: false,
            data_available: true,
        },
        Table18Decision {
            action: SrAction::ServeAndRequestRetransmission,
            reason: None,
            next_state: RetrReq,
        },
    );
    assert_decision(
        RetrRun,
        SrRole::Client,
        SrEvent::RetransmissionRequest {
            in_sequence: true,
            data_available: true,
        },
        Table18Decision {
            action: SrAction::SendDisconnection,
            reason: Some(DisconnectionReason::UnexpectedMessageType),
            next_state: RastaState::Closed,
        },
    );
}

#[test]
fn retransmission_running_data_and_heartbeat_cells_match_table_18() {
    let data = StateMachine::decide(
        RastaState::RetransmissionRunning,
        SrRole::Client,
        SrEvent::Data {
            in_sequence: true,
            confirmed_timestamp_in_sequence: true,
        },
    );
    assert_eq!(data.action, SrAction::DeliverData);
    assert_eq!(data.next_state, RastaState::RetransmissionRunning);

    let heartbeat = StateMachine::decide(
        RastaState::RetransmissionRunning,
        SrRole::Client,
        SrEvent::Heartbeat {
            in_sequence: true,
            confirmed_timestamp_in_sequence: true,
        },
    );
    assert_eq!(heartbeat.action, SrAction::AcceptHeartbeat);
    assert_eq!(heartbeat.next_state, RastaState::Up);
}

#[test]
fn retransmission_requested_ignores_data_like_pdus() {
    for event in [
        SrEvent::Heartbeat {
            in_sequence: true,
            confirmed_timestamp_in_sequence: true,
        },
        SrEvent::Data {
            in_sequence: true,
            confirmed_timestamp_in_sequence: true,
        },
        SrEvent::RetransmittedData {
            in_sequence: true,
            confirmed_timestamp_in_sequence: true,
        },
    ] {
        assert_decision(
            RastaState::RetransmissionRequested,
            SrRole::Server,
            event,
            Table18Decision {
                action: SrAction::Ignore,
                reason: None,
                next_state: RastaState::RetransmissionRequested,
            },
        );
    }
}
