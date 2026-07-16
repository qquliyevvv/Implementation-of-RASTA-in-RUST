//! DIN 5.6 / Table 18 Safety and Retransmission state decisions.

use crate::core::disconnection::DisconnectionReason;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// Safety and Retransmission connection state from DIN VDE V 0831-200 table 18.
pub enum RastaState {
    /// No protocol session or transport activity is active.
    Closed,
    /// A server endpoint is initialized and waiting for a connection request.
    Down,
    /// Connection setup is in progress.
    Start,
    /// Normal connected data transfer is active.
    Up,
    /// A sequence gap was detected and a retransmission response is awaited.
    RetransmissionRequested,
    /// Retransmitted data is being consumed.
    RetransmissionRunning,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// Endpoint role used where table 18 distinguishes connection initiator behavior.
pub enum SrRole {
    /// Lower-identifier endpoint that sends the connection request.
    Client,
    /// Higher-identifier endpoint that waits for and accepts the request.
    Server,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// External service, received-PDU, or timer event evaluated by table 18.
pub enum SrEvent {
    /// Application requests connection establishment.
    OpenConnection,
    /// Application requests connection closure.
    CloseConnection,
    /// Application has data ready for transmission.
    SendData,
    /// A connection request was received.
    ConnectionRequest {
        /// Whether its advertised protocol version is supported.
        version_ok: bool,
    },
    /// A connection response was received.
    ConnectionResponse {
        /// Whether its advertised protocol version is supported.
        version_ok: bool,
    },
    /// A peer requests retained data retransmission.
    RetransmissionRequest {
        /// Whether the request PDU itself has the expected sequence number.
        in_sequence: bool,
        /// Whether every requested retained data PDU remains available.
        data_available: bool,
    },
    /// A retransmission response was received.
    RetransmissionResponse,
    /// A disconnection request was received.
    DisconnectionRequest,
    /// A heartbeat PDU was received.
    Heartbeat {
        /// Whether its PDU sequence number is the expected one.
        in_sequence: bool,
        /// Whether its confirmed timestamp matches retained send history.
        confirmed_timestamp_in_sequence: bool,
    },
    /// A normal application-data PDU was received.
    Data {
        /// Whether its PDU sequence number is the expected one.
        in_sequence: bool,
        /// Whether its confirmed timestamp matches retained send history.
        confirmed_timestamp_in_sequence: bool,
    },
    /// A replayed application-data PDU was received.
    RetransmittedData {
        /// Whether its PDU sequence number is the expected missing number.
        in_sequence: bool,
        /// Whether its confirmed timestamp matches retained send history.
        confirmed_timestamp_in_sequence: bool,
    },
    /// The outgoing idle interval requires a heartbeat action.
    HeartbeatTimeout,
    /// Incoming-message age supervision expired.
    IncomingTimeout,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// Protocol action selected by the total table 18 decision function.
pub enum SrAction {
    /// Consume the event without protocol output or state change.
    Ignore,
    /// Initialize a server and enter its waiting state.
    InitializeServer,
    /// Emit a connection request.
    SendConnectionRequest,
    /// Emit a connection response.
    SendConnectionResponse,
    /// Emit a heartbeat PDU.
    SendHeartbeat,
    /// Emit queued application data.
    SendData,
    /// Accept an in-sequence heartbeat and its confirmations.
    AcceptHeartbeat,
    /// Accept and deliver packetized application data.
    DeliverData,
    /// Emit a retransmission request for the first missing sequence.
    RequestRetransmission,
    /// Replay retained data requested by the peer.
    ServeRetransmission,
    /// Replay peer-requested data and request a gap in the opposite direction.
    ServeAndRequestRetransmission,
    /// Enter replay consumption after a retransmission response.
    BeginRetransmission,
    /// Accept the peer's disconnection and close locally.
    AcceptDisconnection,
    /// Close local state without emitting a PDU.
    CloseWithoutMessage,
    /// Emit a disconnection PDU and close the session.
    SendDisconnection,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
/// Complete result of evaluating one DIN table 18 state/event cell.
pub struct Table18Decision {
    /// Protocol side effect the caller must execute.
    pub action: SrAction,
    /// Standardized reason required by [`SrAction::SendDisconnection`].
    pub reason: Option<DisconnectionReason>,
    /// State to commit after the selected action succeeds.
    pub next_state: RastaState,
}

impl Table18Decision {
    const fn stay(action: SrAction, state: RastaState) -> Self {
        Self {
            action,
            reason: None,
            next_state: state,
        }
    }

    const fn disconnect(reason: DisconnectionReason) -> Self {
        Self {
            action: SrAction::SendDisconnection,
            reason: Some(reason),
            next_state: RastaState::Closed,
        }
    }
}

/// Mutable holder for the current Safety and Retransmission state.
pub struct StateMachine {
    /// State used as the input to the next [`Self::decide`] call.
    pub current_state: RastaState,
}

impl Default for StateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl StateMachine {
    /// Creates a state machine in [`RastaState::Closed`].
    pub const fn new() -> Self {
        Self {
            current_state: RastaState::Closed,
        }
    }

    /// Total Table 18 decision function. Conditions printed inside a table cell
    /// are explicit event fields, so no state/event cell has a fallback or an
    /// unimplemented branch.
    pub const fn decide(state: RastaState, role: SrRole, event: SrEvent) -> Table18Decision {
        use RastaState::{
            Closed, Down, RetransmissionRequested as RetrReq, RetransmissionRunning as RetrRun,
            Start, Up,
        };
        use SrAction as A;
        use SrEvent as E;

        match event {
            E::OpenConnection => match state {
                Closed if matches!(role, SrRole::Server) => {
                    Table18Decision::stay(A::InitializeServer, Down)
                }
                Closed => Table18Decision::stay(A::SendConnectionRequest, Start),
                Down => Table18Decision::stay(A::CloseWithoutMessage, Closed),
                Start | Up | RetrReq | RetrRun => {
                    Table18Decision::disconnect(DisconnectionReason::ServiceNotAllowed)
                }
            },
            E::CloseConnection => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down => Table18Decision::stay(A::CloseWithoutMessage, Closed),
                Start | Up | RetrReq | RetrRun => {
                    Table18Decision::disconnect(DisconnectionReason::UserRequest)
                }
            },
            E::SendData => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down => Table18Decision::stay(A::CloseWithoutMessage, Closed),
                Start => Table18Decision::disconnect(DisconnectionReason::ServiceNotAllowed),
                Up => Table18Decision::stay(A::SendData, Up),
                RetrReq => Table18Decision::stay(A::SendData, RetrReq),
                RetrRun => Table18Decision::stay(A::SendData, RetrRun),
            },
            E::ConnectionRequest { version_ok } => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down if version_ok => Table18Decision::stay(A::SendConnectionResponse, Start),
                Down => Table18Decision::disconnect(DisconnectionReason::ProtocolVersionError),
                Start | Up | RetrReq | RetrRun => {
                    Table18Decision::disconnect(DisconnectionReason::UnexpectedMessageType)
                }
            },
            E::ConnectionResponse { version_ok } => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down => Table18Decision::stay(A::Ignore, Down),
                Start if matches!(role, SrRole::Server) => {
                    Table18Decision::disconnect(DisconnectionReason::UnexpectedMessageType)
                }
                Start if version_ok => Table18Decision::stay(A::SendHeartbeat, Up),
                Start => Table18Decision::disconnect(DisconnectionReason::ProtocolVersionError),
                Up | RetrReq | RetrRun => {
                    Table18Decision::disconnect(DisconnectionReason::UnexpectedMessageType)
                }
            },
            E::RetransmissionRequest {
                in_sequence,
                data_available,
            } => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down => Table18Decision::stay(A::Ignore, Down),
                Start => Table18Decision::disconnect(DisconnectionReason::UnexpectedMessageType),
                Up if !data_available => {
                    Table18Decision::disconnect(DisconnectionReason::RetransmissionDataUnavailable)
                }
                Up if in_sequence => Table18Decision::stay(A::ServeRetransmission, Up),
                Up => Table18Decision::stay(A::ServeAndRequestRetransmission, RetrReq),
                RetrReq if !data_available => {
                    Table18Decision::disconnect(DisconnectionReason::RetransmissionDataUnavailable)
                }
                RetrReq if in_sequence => Table18Decision::stay(A::ServeRetransmission, RetrReq),
                RetrReq => Table18Decision::stay(A::ServeAndRequestRetransmission, RetrReq),
                RetrRun if in_sequence => {
                    Table18Decision::disconnect(DisconnectionReason::UnexpectedMessageType)
                }
                RetrRun if !data_available => {
                    Table18Decision::disconnect(DisconnectionReason::RetransmissionDataUnavailable)
                }
                RetrRun => Table18Decision::stay(A::ServeAndRequestRetransmission, RetrReq),
            },
            E::RetransmissionResponse => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down => Table18Decision::stay(A::Ignore, Down),
                RetrReq => Table18Decision::stay(A::BeginRetransmission, RetrRun),
                Start | Up | RetrRun => {
                    Table18Decision::disconnect(DisconnectionReason::UnexpectedMessageType)
                }
            },
            E::DisconnectionRequest => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down => Table18Decision::stay(A::Ignore, Down),
                Start | Up | RetrReq | RetrRun => {
                    Table18Decision::stay(A::AcceptDisconnection, Closed)
                }
            },
            E::Heartbeat {
                in_sequence,
                confirmed_timestamp_in_sequence,
            } => Self::data_like_decision(
                state,
                role,
                false,
                in_sequence,
                confirmed_timestamp_in_sequence,
            ),
            E::Data {
                in_sequence,
                confirmed_timestamp_in_sequence,
            } => Self::data_like_decision(
                state,
                role,
                true,
                in_sequence,
                confirmed_timestamp_in_sequence,
            ),
            E::RetransmittedData {
                in_sequence,
                confirmed_timestamp_in_sequence,
            } => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down => Table18Decision::stay(A::Ignore, Down),
                Start | Up => {
                    Table18Decision::disconnect(DisconnectionReason::UnexpectedMessageType)
                }
                RetrReq => Table18Decision::stay(A::Ignore, RetrReq),
                RetrRun if !in_sequence => Table18Decision::stay(A::RequestRetransmission, RetrReq),
                RetrRun if !confirmed_timestamp_in_sequence => {
                    Table18Decision::disconnect(DisconnectionReason::ProtocolSequenceError)
                }
                RetrRun => Table18Decision::stay(A::DeliverData, RetrRun),
            },
            E::HeartbeatTimeout => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down => Table18Decision::stay(A::Ignore, Down),
                Start if matches!(role, SrRole::Client) => Table18Decision::stay(A::Ignore, Start),
                Start => Table18Decision::stay(A::SendHeartbeat, Start),
                Up => Table18Decision::stay(A::SendHeartbeat, Up),
                RetrReq => Table18Decision::stay(A::SendHeartbeat, RetrReq),
                RetrRun => Table18Decision::stay(A::SendHeartbeat, RetrRun),
            },
            E::IncomingTimeout => match state {
                Closed => Table18Decision::stay(A::Ignore, Closed),
                Down => Table18Decision::stay(A::Ignore, Down),
                Start | Up | RetrReq | RetrRun => {
                    Table18Decision::disconnect(DisconnectionReason::IncomingTimeout)
                }
            },
        }
    }

    const fn data_like_decision(
        state: RastaState,
        role: SrRole,
        is_data: bool,
        in_sequence: bool,
        cts_in_sequence: bool,
    ) -> Table18Decision {
        use RastaState::{
            Closed, Down, RetransmissionRequested as RetrReq, RetransmissionRunning as RetrRun,
            Start, Up,
        };
        use SrAction as A;
        match state {
            Closed => Table18Decision::stay(A::Ignore, Closed),
            Down => Table18Decision::stay(A::Ignore, Down),
            Start if !is_data && matches!(role, SrRole::Server) && !in_sequence => {
                Table18Decision::disconnect(DisconnectionReason::ConnectionSetupSequenceError)
            }
            Start if !is_data && matches!(role, SrRole::Server) && !cts_in_sequence => {
                Table18Decision::disconnect(DisconnectionReason::ProtocolSequenceError)
            }
            Start if !is_data && matches!(role, SrRole::Server) => {
                Table18Decision::stay(A::AcceptHeartbeat, Up)
            }
            Start => Table18Decision::disconnect(DisconnectionReason::UnexpectedMessageType),
            Up if !in_sequence => Table18Decision::stay(A::RequestRetransmission, RetrReq),
            Up if !cts_in_sequence => {
                Table18Decision::disconnect(DisconnectionReason::ProtocolSequenceError)
            }
            Up if is_data => Table18Decision::stay(A::DeliverData, Up),
            Up => Table18Decision::stay(A::AcceptHeartbeat, Up),
            RetrReq => Table18Decision::stay(A::Ignore, RetrReq),
            RetrRun if !in_sequence => Table18Decision::stay(A::RequestRetransmission, RetrReq),
            RetrRun if !cts_in_sequence => {
                Table18Decision::disconnect(DisconnectionReason::ProtocolSequenceError)
            }
            RetrRun if is_data => Table18Decision::stay(A::DeliverData, RetrRun),
            RetrRun => Table18Decision::stay(A::AcceptHeartbeat, Up),
        }
    }

    /// Commits a decision returned by [`Self::decide`].
    pub fn apply(&mut self, decision: Table18Decision) {
        self.current_state = decision.next_state;
    }
}
