# Task 4 — Interoperability Test Report

## 1. Scope

The purpose of these tests is to verify that the Rust RaSTA implementation can communicate
with an independent RaSTA implementation and can recover from network faults.

The external implementation used for interoperability testing is `librasta`.
Additional fault-recovery tests were executed between two Rust RaSTA nodes.

## 2. Test environment

- Rust RaSTA implementation: this repository
- External implementation: pinned `librasta` revision
- Transport: UDP
- Safety-code profiles:
  - no safety code
  - MD4 lower 8 bytes
- Fault injection: `interop/fault_proxy.py`
- Test automation: scripts in the `scripts` directory

## 3. Base interoperability tests

| Test case | Expected result | Observed result |
|---|---|---|
| Rust client → librasta server, no safety code | Connection, data exchange, heartbeat and disconnection succeed | PASS |
| Rust client → librasta server, MD4 lower 8 | Connection, data exchange, heartbeat and disconnection succeed | PASS |
| librasta client → Rust server, no safety code | Connection, data exchange, heartbeat and disconnection succeed | PASS |
| librasta client → Rust server, MD4 lower 8 | Connection, data exchange, heartbeat and disconnection succeed | PASS |

Evidence:

```text
test-logs/librasta-20260715-222100-165477602-176555/
```

## 4. Fault-injection tests

The following network conditions were simulated:

| Fault scenario | Expected behaviour | Observed result |
|---|---|---|
| Passthrough | Normal communication succeeds | PASS |
| Packet reordering | Messages are reordered or deferred correctly | PASS |
| Packet duplication | Duplicate packets are rejected | PASS |
| Packet delay | Delayed packets remain within protocol timing limits | PASS |
| Peer silence / timeout | Connection closes after the incoming-message timeout | PASS |
| Packet loss | Missing sequence numbers trigger retransmission handling | PASS |

Evidence:

```text
test-logs/librasta-fault-20260716-040639-350072111-765282/
test-logs/rust-fault-20260716-041804-367311135-789104/
```

## 5. Cross-machine verification

The implementation was also verified between two different physical computers.

The following functionality was confirmed:

- connection establishment;
- bidirectional data exchange;
- heartbeat exchange;
- graceful disconnection.

Evidence:

```text
test-logs/tailscale-SUCCESS-crossmachine/
```
## 6. Identified interoperability discrepancy

During the packet-loss scenario, the Rust implementation correctly detected the missing
sequence number, entered the retransmission states, and sent a well-formed Retransmission
Request.

The tested librasta example returned a Retransmission Response but did not retransmit the
lost application Data PDU. Therefore, full payload recovery did not complete in this specific
Rust-to-librasta scenario.

Complete retransmission recovery, including retransmitted application data, was successfully
verified separately in the Rust-to-Rust fault-injection tests.

## 7. Conclusion

The Rust implementation successfully interoperates with the independent `librasta`
implementation in both client and server configurations.

The interoperability tests verified connection establishment, bidirectional communication,
heartbeat processing, graceful disconnection, and compatibility with both supported
safety-code profiles.

The additional fault-injection tests verified correct behaviour under packet loss,
packet reordering, packet duplication, packet delay and timeout conditions.