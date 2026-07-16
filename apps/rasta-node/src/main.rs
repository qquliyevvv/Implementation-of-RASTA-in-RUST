//! Command-line RaSTA endpoint used by the local two-process validation.
//!
//! The binary configures one client or server endpoint, exchanges bounded
//! application payloads over UDP, requires heartbeat evidence in both
//! directions, and completes with a graceful user-request disconnect.

use rasta_core::application::api::{ConnectionStatus, RastaService};
use rasta_core::core::config::{
    NetworkId, ProjectConfig, RastaConfig, RedundancyCheckCode, RedundancyConfig,
    TransportChannelSet,
};
use rasta_core::core::disconnection::DisconnectionReason;
use rasta_core::core::safety_code::{SafetyCodeConfig, SafetyCodeMode};
use rasta_platform::{ChannelId, Transport};
use rasta_std::{DisabledTransport, StdClock, StdTimer, UdpSocketTransport};
use std::env;
use std::fs;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

struct Options {
    role: Role,
    local: String,
    remote: String,
    /// Optional second redundancy channel. When both are set, the node runs the
    /// DIN redundancy layer over two real UDP channels instead of one.
    local_b: Option<String>,
    remote_b: Option<String>,
    sender_id: u32,
    remote_id: u32,
    network_id: NetworkId,
    safety_code: SafetyCodeConfig,
    redundancy: RedundancyConfig,
    t_max: u32,
    initial_seq: u32,
    heartbeat_ms: u32,
    n_send_max: u16,
    messages_without_acknowledgement: u16,
    max_packetization_factor: u16,
    diagnostic_window: u32,
    t_seq: u32,
    message_count: u32,
    disconnect_delay_ms: u64,
    run_timeout_ms: u64,
}

fn main() -> ExitCode {
    if is_help_request(env::args()) {
        print_help();
        return ExitCode::SUCCESS;
    }
    let numeric_exit_code = match run() {
        Ok(()) => 0u8,
        Err(error) => {
            eprintln!("[ERROR] {error}");
            1u8
        }
    };
    if let Some(path) = env::args()
        .position(|argument| argument == "--exit-code-file")
        .and_then(|index| index.checked_add(1))
        .and_then(|index| env::args().nth(index))
        && let Err(error) = fs::write(&path, numeric_exit_code.to_string())
    {
        eprintln!("[ERROR] failed to write exit-code file '{path}': {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::from(numeric_exit_code)
}

fn is_help_request<I, S>(arguments: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    arguments
        .into_iter()
        .any(|argument| matches!(argument.as_ref(), "--help" | "-h"))
}

fn run() -> Result<(), String> {
    let options = parse_options()?;
    print_configuration(&options);

    let channel_a = ChannelId::new(1).ok_or("invalid primary channel id")?;
    let transport_a =
        UdpSocketTransport::new_with_channel(&options.local, &options.remote, channel_a)
            .map_err(|error| format!("failed to create UDP transport: {error:?}"))?;
    let config = RastaConfig {
        sender_id: options.sender_id,
        remote_id: options.remote_id,
        safety_code: options.safety_code,
        redundancy: options.redundancy,
        t_max: options.t_max,
        initial_seq: options.initial_seq,
        heartbeat_interval_ms: options.heartbeat_ms,
        n_send_max: options.n_send_max,
        t_seq: options.t_seq,
    };

    // The second redundancy channel is wired only when both of its addresses are
    // given. The two arms build differently-typed services (a real second UDP
    // channel vs. a disabled one), so each hands off to the shared generic run
    // loop rather than duplicating it.
    match (options.local_b.as_deref(), options.remote_b.as_deref()) {
        (Some(local_b), Some(remote_b)) => {
            let channel_b = ChannelId::new(2).ok_or("invalid secondary channel id")?;
            let transport_b = UdpSocketTransport::new_with_channel(local_b, remote_b, channel_b)
                .map_err(|error| format!("failed to create secondary UDP transport: {error:?}"))?;
            let project = ProjectConfig::try_new(
                options.network_id,
                config,
                options.messages_without_acknowledgement,
                options.max_packetization_factor,
                options.diagnostic_window,
                TransportChannelSet::try_new(&[channel_a, channel_b]).map_err(|error| {
                    format!("invalid transport channel configuration: {error:?}")
                })?,
            )
            .map_err(|error| format!("invalid RaSTA project configuration: {error:?}"))?;
            let service = RastaService::try_new_project(
                transport_a,
                transport_b,
                StdTimer::new(),
                StdClock,
                project,
            )
            .map_err(|error| format!("invalid RaSTA service configuration: {error:?}"))?;
            drive_service(service, &options)
        }
        _ => {
            let project = ProjectConfig::try_new(
                options.network_id,
                config,
                options.messages_without_acknowledgement,
                options.max_packetization_factor,
                options.diagnostic_window,
                TransportChannelSet::try_new(&[channel_a]).map_err(|error| {
                    format!("invalid transport channel configuration: {error:?}")
                })?,
            )
            .map_err(|error| format!("invalid RaSTA project configuration: {error:?}"))?;
            let service = RastaService::try_new_project(
                transport_a,
                DisabledTransport::new(),
                StdTimer::new(),
                StdClock,
                project,
            )
            .map_err(|error| format!("invalid RaSTA service configuration: {error:?}"))?;
            drive_service(service, &options)
        }
    }
}

fn drive_service<T1, T2>(
    mut service: RastaService<T1, T2, StdTimer, StdClock>,
    options: &Options,
) -> Result<(), String>
where
    T1: Transport,
    T2: Transport,
{
    service
        .open_connection()
        .map_err(|error| format!("OpenConnection failed: {error:?}"))?;
    match options.role {
        Role::Client => println!("[LOG] Client sent ConnectionRequest"),
        Role::Server => println!("[LOG] Server opened and is waiting in Down"),
    }

    let started = Instant::now();
    let mut last_status = service.status();
    let mut sent_messages = 0u32;
    let mut received_messages = 0u32;
    let mut last_response_at = None;

    loop {
        // The CLI does not act on application notifications, but the protocol
        // engine pushes one per observable state change into a bounded 16-slot
        // queue. Under a burst of state changes (e.g. a retransmission sequence
        // over a lossy link) that queue would otherwise fill, and poll() would
        // surface NotificationQueueFull — designed backpressure — as a fatal
        // error, tearing down an otherwise healthy connection. Draining the
        // queue each iteration keeps the engine's backpressure satisfied
        // without altering any protocol behaviour.
        while service.next_notification().is_ok() {}

        service
            .poll()
            .map_err(|error| format!("protocol processing failed: {error:?}"))?;

        let status = service.status();
        if status != last_status {
            println!("[LOG] State Changed: {last_status:?} -> {status:?}");
            last_status = status;
        }

        while service.has_received_data() {
            let mut buffer = [0u8; 256];
            let length = service
                .receive_data(&mut buffer)
                .map_err(|error| format!("application receive failed: {error:?}"))?;
            let received = core::str::from_utf8(
                buffer
                    .get(..length)
                    .ok_or_else(|| "invalid application receive length".to_string())?,
            )
            .map_err(|_| "received application payload is not UTF-8".to_string())?;

            match options.role {
                Role::Server => {
                    let index = received_messages.saturating_add(1);
                    let expected = client_message(index, options.message_count);
                    if !application_payload_matches(received, &expected) {
                        return Err(format!(
                            "server expected application payload '{expected}', received '{received}'"
                        ));
                    }
                    println!("[LOG] Server received payload {index}: '{received}'");
                    let response = server_message(index, options.message_count);
                    service
                        .send_data(response.as_bytes())
                        .map_err(|error| format!("server response send failed: {error:?}"))?;
                    println!("[LOG] Server sent payload {index}: '{response}'");
                    received_messages = index;
                }
                Role::Client => {
                    let index = received_messages.saturating_add(1);
                    let expected = server_message(index, options.message_count);
                    if !application_payload_matches(received, &expected) {
                        return Err(format!(
                            "client expected application payload '{expected}', received '{received}'"
                        ));
                    }
                    println!("[LOG] Client received payload {index}: '{received}'");
                    received_messages = index;
                    last_response_at = Some(Instant::now());
                }
            }
        }

        if options.role == Role::Client
            && status == ConnectionStatus::Up
            && sent_messages == received_messages
            && sent_messages < options.message_count
        {
            let index = sent_messages.saturating_add(1);
            let message = client_message(index, options.message_count);
            service
                .send_data(message.as_bytes())
                .map_err(|error| format!("client data send failed: {error:?}"))?;
            println!("[LOG] Client sent payload {index}: '{message}'");
            sent_messages = index;
        }

        if options.role == Role::Client
            && received_messages == options.message_count
            && last_response_at.is_some_and(|time| {
                time.elapsed() >= Duration::from_millis(options.disconnect_delay_ms)
            })
            && heartbeat_evidence_complete(
                service.get_connection().event_counters.sent_heartbeats,
                service.get_connection().event_counters.received_heartbeats,
            )
        {
            service
                .close_connection()
                .map_err(|error| format!("graceful disconnect failed: {error:?}"))?;
            let events = service.get_connection().event_counters;
            println!(
                "[LOG] Heartbeats observed: sent={}, received={}",
                events.sent_heartbeats, events.received_heartbeats
            );
            println!("[LOG] Graceful disconnect sent with reason 0");
            println!("[RESULT] PASS: client completed bidirectional exchange");
            return Ok(());
        }

        if options.role == Role::Server && status == ConnectionStatus::Closed {
            if received_messages != options.message_count {
                return Err(format!(
                    "server closed after {received_messages}/{} expected messages",
                    options.message_count
                ));
            }
            let disconnect = service
                .get_connection()
                .last_disconnection_received
                .ok_or_else(|| {
                    "server closed without a decoded DisconnectionRequest".to_string()
                })?;
            if disconnect.reason != DisconnectionReason::UserRequest {
                return Err(format!(
                    "server expected user disconnect reason 0, received {:?}",
                    disconnect.reason
                ));
            }
            let events = service.get_connection().event_counters;
            if !heartbeat_evidence_complete(events.sent_heartbeats, events.received_heartbeats) {
                return Err(format!(
                    "heartbeat evidence missing: sent={}, received={}",
                    events.sent_heartbeats, events.received_heartbeats
                ));
            }
            println!(
                "[LOG] Heartbeats observed: sent={}, received={}",
                events.sent_heartbeats, events.received_heartbeats
            );
            println!("[LOG] Graceful disconnect received with reason 0");
            println!("[RESULT] PASS: server completed bidirectional exchange");
            return Ok(());
        }

        if started.elapsed() >= Duration::from_millis(options.run_timeout_ms) {
            return Err(format!(
                "run timeout after {} ms (state={:?}, sent={}, received={})",
                options.run_timeout_ms, status, sent_messages, received_messages
            ));
        }
        // The CLI never drives protocol correctness with a sleep. Yielding is
        // only cooperative scheduling; all protocol deadlines come from the
        // injected monotonic clock/timer path.
        thread::yield_now();
    }
}

fn parse_options() -> Result<Options, String> {
    let args: Vec<String> = env::args().collect();
    let role_value = required_value(&args, "--role")?;
    let role = match role_value.to_ascii_lowercase().as_str() {
        "a" | "client" => Role::Client,
        "b" | "server" => Role::Server,
        _ => return Err("--role must be a/client or b/server".to_string()),
    };
    let local = required_value(&args, "--local")?.to_string();
    let remote = required_value(&args, "--remote")?.to_string();
    let sender_id = optional_u32(&args, "--sender-id")?.unwrap_or(match role {
        Role::Client => 0x1234,
        Role::Server => 0x5678,
    });
    let remote_id = optional_u32(&args, "--remote-id")?.unwrap_or(match role {
        Role::Client => 0x5678,
        Role::Server => 0x1234,
    });
    if role == Role::Client && sender_id >= remote_id {
        return Err("RaSTA client must have the lower endpoint ID".to_string());
    }
    if role == Role::Server && sender_id <= remote_id {
        return Err("RaSTA server must have the higher endpoint ID".to_string());
    }
    let network_id = NetworkId::new(optional_u32(&args, "--network-id")?.unwrap_or(1));

    let safety_mode = optional_value(&args, "--safety-code").unwrap_or("md4low8");
    let md4_initial_value = match optional_value(&args, "--md4-initial-value") {
        Some(value) => parse_hex_16_bytes(value)?,
        None => SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
    };
    let safety_code = match safety_mode.to_ascii_lowercase().as_str() {
        "none" => SafetyCodeConfig {
            mode: SafetyCodeMode::None,
            md4_initial_value: [0; 16],
        },
        "md4low8" => SafetyCodeConfig::md4_low8(md4_initial_value),
        "md4full16" => SafetyCodeConfig {
            mode: SafetyCodeMode::Md4Full16,
            md4_initial_value,
        },
        _ => return Err("--safety-code must be none, md4low8, or md4full16".to_string()),
    };
    let check_code = match optional_value(&args, "--redundancy")
        .unwrap_or("none")
        .to_ascii_lowercase()
        .as_str()
    {
        "none" => RedundancyCheckCode::None,
        "crc32b" => RedundancyCheckCode::Crc32TypeB,
        "crc32c" => RedundancyCheckCode::Crc32TypeC,
        "crc16d" => RedundancyCheckCode::Crc16TypeD,
        "crc16e" => RedundancyCheckCode::Crc16TypeE,
        _ => {
            return Err("--redundancy must be none, crc32b, crc32c, crc16d, or crc16e".to_string());
        }
    };

    let n_send_max_u32 = optional_u32(&args, "--n-send-max")?.unwrap_or(10);
    let n_send_max =
        u16::try_from(n_send_max_u32).map_err(|_| "--n-send-max must fit in u16".to_string())?;
    let messages_without_acknowledgement_u32 = optional_u32(&args, "--mwa")?.unwrap_or(5);
    let messages_without_acknowledgement = u16::try_from(messages_without_acknowledgement_u32)
        .map_err(|_| "--mwa must fit in u16".to_string())?;
    let max_packetization_factor_u32 = optional_u32(&args, "--n-max-packet")?.unwrap_or(4);
    let max_packetization_factor = u16::try_from(max_packetization_factor_u32)
        .map_err(|_| "--n-max-packet must fit in u16".to_string())?;
    let diagnostic_window = optional_u32(&args, "--n-diag-window")?.unwrap_or(20);
    let message_count = optional_u32(&args, "--message-count")?.unwrap_or(3);
    if message_count == 0 || message_count > 100 {
        return Err("--message-count must be in 1..=100".to_string());
    }
    let n_diagnose = validated_n_diagnose(optional_u32(&args, "--n-diagnose")?)?;
    let local_b = optional_value(&args, "--local-b").map(str::to_string);
    let remote_b = optional_value(&args, "--remote-b").map(str::to_string);
    if local_b.is_some() != remote_b.is_some() {
        return Err(
            "--local-b and --remote-b must be given together (second redundancy channel)"
                .to_string(),
        );
    }

    Ok(Options {
        role,
        local,
        remote,
        local_b,
        remote_b,
        sender_id,
        remote_id,
        network_id,
        safety_code,
        redundancy: RedundancyConfig {
            check_code,
            n_diagnose,
        },
        t_max: optional_u32(&args, "--t-max")?.unwrap_or(5_000),
        initial_seq: optional_u32(&args, "--initial-seq")?.unwrap_or(match role {
            Role::Client => 100,
            Role::Server => 500,
        }),
        heartbeat_ms: optional_u32(&args, "--heartbeat")?.unwrap_or(500),
        n_send_max,
        messages_without_acknowledgement,
        max_packetization_factor,
        diagnostic_window,
        t_seq: optional_u32(&args, "--t-seq")?.unwrap_or(100),
        message_count,
        disconnect_delay_ms: u64::from(
            optional_u32(&args, "--disconnect-delay-ms")?.unwrap_or(750),
        ),
        run_timeout_ms: u64::from(optional_u32(&args, "--run-timeout-ms")?.unwrap_or(15_000)),
    })
}

fn validated_n_diagnose(value: Option<u32>) -> Result<u32, String> {
    let value = value.unwrap_or(20);
    if !(1..=40).contains(&value) {
        Err("--n-diagnose must be a message count in 1..=40".to_string())
    } else {
        Ok(value)
    }
}

fn required_value<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    optional_value(args, name).ok_or_else(|| format!("missing required option {name}"))
}

fn optional_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|argument| argument == name)
        .and_then(|index| index.checked_add(1))
        .and_then(|index| args.get(index))
        .map(String::as_str)
}

fn optional_u32(args: &[String], name: &str) -> Result<Option<u32>, String> {
    match optional_value(args, name) {
        Some(value) => parse_u32(value)
            .map(Some)
            .ok_or_else(|| format!("invalid numeric value for {name}: '{value}'")),
        None => Ok(None),
    }
}

fn parse_u32(value: &str) -> Option<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn parse_hex_16_bytes(value: &str) -> Result<[u8; 16], String> {
    let clean = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if clean.len() != 32 {
        return Err("--md4-initial-value must contain exactly 32 hexadecimal digits".to_string());
    }
    let mut bytes = [0u8; 16];
    for (index, destination) in bytes.iter_mut().enumerate() {
        let start = index
            .checked_mul(2)
            .ok_or_else(|| "MD4 IV index overflow".to_string())?;
        let end = start
            .checked_add(2)
            .ok_or_else(|| "MD4 IV index overflow".to_string())?;
        let byte = clean
            .get(start..end)
            .ok_or_else(|| "invalid MD4 IV byte boundary".to_string())?;
        *destination = u8::from_str_radix(byte, 16)
            .map_err(|_| format!("invalid hexadecimal MD4 IV byte '{byte}'"))?;
    }
    Ok(bytes)
}

fn client_message(index: u32, total: u32) -> String {
    format!("Hello from A {index}/{total}")
}

fn server_message(index: u32, total: u32) -> String {
    format!("Hello from B {index}/{total}")
}

fn application_payload_matches(received: &str, expected: &str) -> bool {
    received.trim_end_matches(['\r', '\n']) == expected
}

fn heartbeat_evidence_complete(sent: u32, received: u32) -> bool {
    sent > 0 && received > 0
}

fn print_configuration(options: &Options) {
    println!("[LOG] Starting RaSTA endpoint: {:?}", options.role);
    println!("[LOG] Local UDP: {}", options.local);
    println!("[LOG] Remote UDP: {}", options.remote);
    match (&options.local_b, &options.remote_b) {
        (Some(local_b), Some(remote_b)) => {
            println!("[LOG] Channel 2 local UDP:  {local_b}");
            println!("[LOG] Channel 2 remote UDP: {remote_b}");
            println!("[LOG] Redundancy channels: 2");
        }
        _ => println!("[LOG] Redundancy channels: 1"),
    }
    println!(
        "[LOG] IDs: local=0x{:08X}, remote=0x{:08X}",
        options.sender_id, options.remote_id
    );
    println!("[LOG] RaSTA network: {}", options.network_id.get());
    println!("[LOG] Protocol version: 0303");
    println!("[LOG] Safety code: {:?}", options.safety_code.mode);
    println!(
        "[LOG] Redundancy check: {:?}",
        options.redundancy.check_code
    );
    println!(
        "[LOG] Timers: T_MAX={}ms, T_H={}ms, T_SEQ={}ms; N_DIAGNOSE={} messages",
        options.t_max, options.heartbeat_ms, options.t_seq, options.redundancy.n_diagnose
    );
    println!("[LOG] Nsendmax: {}", options.n_send_max);
    println!(
        "[LOG] MWA={}, NmaxPacket={}, NdiagWindow={}",
        options.messages_without_acknowledgement,
        options.max_packetization_factor,
        options.diagnostic_window
    );
    println!("[LOG] Message count: {}", options.message_count);
}

fn print_help() {
    println!(
        "rasta_node --role <a|b|client|server> --local <IP:PORT> --remote <IP:PORT> [options]"
    );
    println!("  --sender-id <u32|0xHEX>       local RaSTA ID");
    println!("  --remote-id <u32|0xHEX>       peer RaSTA ID");
    println!("  --network-id <u32|0xHEX>      project RaSTA network ID");
    println!("  --safety-code <none|md4low8|md4full16>");
    println!("  --md4-initial-value <32 hex digits>");
    println!("  --redundancy <none|crc32b|crc32c|crc16d|crc16e>");
    println!("  --local-b <IP:PORT> --remote-b <IP:PORT>   optional 2nd redundancy channel");
    println!("  --t-max <ms> --heartbeat <ms> --t-seq <ms> --n-diagnose <messages>");
    println!("  --initial-seq <u32> --n-send-max <u16> --mwa <u16>");
    println!("  --n-max-packet <u16> --n-diag-window <messages>");
    println!("  --message-count <1..100>");
    println!("  --disconnect-delay-ms <ms> --run-timeout-ms <ms>");
    println!("  --exit-code-file <path>       test harness exit-code record");
}

#[cfg(test)]
mod tests {
    use super::{
        application_payload_matches, heartbeat_evidence_complete, is_help_request,
        validated_n_diagnose,
    };
    use rasta_platform::{Transport, TransportError};
    use rasta_std::DisabledTransport;

    #[test]
    fn disabled_transport_never_masks_a_primary_send_failure() {
        let mut transport = DisabledTransport::new();
        assert_eq!(transport.send(b"frame"), Err(TransportError::SendFailed));
        assert_eq!(transport.receive(&mut [0u8; 8]), Ok(0));
    }

    #[test]
    fn heartbeat_evidence_requires_both_directions() {
        assert!(!heartbeat_evidence_complete(0, 0));
        assert!(!heartbeat_evidence_complete(1, 0));
        assert!(!heartbeat_evidence_complete(0, 1));
        assert!(heartbeat_evidence_complete(1, 1));
    }

    #[test]
    fn n_diagnose_is_a_bounded_incoming_message_count() {
        assert_eq!(validated_n_diagnose(None), Ok(20));
        assert_eq!(validated_n_diagnose(Some(1)), Ok(1));
        assert_eq!(validated_n_diagnose(Some(40)), Ok(40));
        assert!(validated_n_diagnose(Some(0)).is_err());
        assert!(validated_n_diagnose(Some(41)).is_err());
    }

    #[test]
    fn interactive_librasta_line_endings_are_accepted_but_payload_changes_are_not() {
        assert!(application_payload_matches(
            "Hello from B 1/1\n",
            "Hello from B 1/1"
        ));
        assert!(application_payload_matches(
            "Hello from B 1/1\r\n",
            "Hello from B 1/1"
        ));
        assert!(!application_payload_matches(
            "Hello from B 2/1\n",
            "Hello from B 1/1"
        ));
    }

    #[test]
    fn help_flags_are_recognized_without_treating_other_arguments_as_help() {
        assert!(is_help_request(["rasta_node", "--help"]));
        assert!(is_help_request(["rasta_node", "-h"]));
        assert!(!is_help_request(["rasta_node", "--role", "client"]));
    }
}
