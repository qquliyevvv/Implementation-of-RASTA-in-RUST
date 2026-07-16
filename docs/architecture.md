# Task 3 architecture

## Safety boundary and dependency direction

The repository is a Cargo workspace with one-way dependencies:

```text
                          apps/rasta-node
                         /               \
                        v                 v
              crates/rasta-core     crates/rasta-std
                        |                 |
                        +--------+--------+
                                 v
                      crates/rasta-platform
```

`rasta-platform` and `rasta-core` are the safety-critical, allocation-free boundary. Both are unconditionally `#![no_std]` and `#![deny(unsafe_code)]`. `rasta-core` depends only on interface definitions from `rasta-platform`; it cannot reach sockets, the operating system, wall-clock time, threads, or an allocator. The desktop crates are outside that boundary and must convert environmental failures into the explicit platform errors consumed by the core.

This is an architectural and testability claim, not a safety certification or a complete product-conformity claim.

## Crate responsibilities

| Crate | Responsibility | Forbidden responsibility |
|---|---|---|
| `rasta-platform` | Allocation-free traits for monotonic time, timers, complete-datagram transport, channel identity, logging, and diagnostic sinks. | Protocol state, OS adapters, sockets, allocation. |
| `rasta-core` | SR and redundancy PDUs, safety/check codes, sequence and timestamp arithmetic, fixed buffers, state machines, timers driven by abstract input, retransmission, diagnostics, configuration, and application services. | OS calls, sockets, threads, wall clock, dynamic allocation. |
| `rasta-std` | UDP, monotonic clock, timer, disabled-channel, and desktop/test adapters implementing `rasta-platform`. | RaSTA state or PDU decisions. |
| `rasta-node` | CLI parsing, deployment validation, construction/wiring, process diagnostics, and a two-process demonstration. | Duplicated protocol rules or direct PDU construction. |

The previous root package, feature-gated pseudo-`no_std` boundary, flat platform module, and `std_impl` feature are removed. There is exactly one implementation of protocol logic.

## Platform independence

The core receives time only from `Clock::now_ms`, using a wrapping `u32` monotonic millisecond count. It arms/stops a caller-owned `Timer`; it never sleeps or reads a system clock. A `Transport` supplies complete redundancy PDUs and reports send, receive, and capacity failures explicitly. Each adapter can expose a stable `ChannelId`, while destination addressing remains deployment-owned state in the adapter.

This division supports:

- portability: a target supplies trait implementations without changing protocol code;
- deterministic testing: fake clocks/transports drive real production transitions without sleeping;
- review: OS failure handling and protocol decisions reside in different crates;
- constant memory: core and trait signatures use fixed arrays or caller-provided slices.

## Application flow

```text
Open / Close / SendData / ReceiveData / StateRequest
                         |
                         v
              fixed application services
                         |
          +--------------+--------------+
          v                             v
 receive/state/diagnostic       fixed application RX queue
     notifications                       |
          +-------------------------------+
                          |
                          v
                  SR protocol engine
```

Application-message boundaries are encoded with the Table 16 little-endian length prefix and retained as individual fixed-queue entries on receive. Output capacity errors do not consume a queued message. Notifications contain values, not borrowed references to mutable protocol storage.

## Protocol-layer flow

```text
application message
       |
       v
packetization -> SR PDU -> safety code -> retained unconfirmed state
       |                                      |
       |                                      v
       |                            confirmation/retransmission
       v
redundancy PDU -> identical configured channels -> transport adapters

transport adapters -> check code / SeqRX / duplicate suppression
       -> fixed DeferQueue / Tseq ordering -> SR receive checks
       -> application RX queue and notifications
```

The outer redundancy sequence is independent of the SR sequence. Only the redundancy layer reorders transport copies. The SR layer detects a missing SR PDU and executes the DIN retransmission procedure; it does not run a competing reordering timeout.

## Atomic state changes

Outgoing state changes follow prepare/send/commit ordering. A sequence number, retained Data entry, state transition, or timer rewind is committed only after the required lower-layer send result has been accepted. A dual-channel send uses one encoded redundancy PDU and one `SeqTX` value for all channels. Channel-specific failures remain observable and are never converted into fake success by a disabled adapter.

Receive processing first establishes exact frame length and verifies the configured safety/check code. Only then does it interpret address/type/sequence/timestamp fields. Invalid input is rejected with its defined saturating diagnostic counter; protocol disconnects are limited to Table 18 actions.

## Fixed memory

All core queues use fixed arrays. Runtime parameters are validated against their compile-time limits instead of being truncated. Exhaustion returns an explicit error, rejects the incoming frame, or applies the specific DIN transition; it never overwrites unconfirmed data. The concrete capacities are defined by the fixed-size data structures and validated configuration limits in the source code.

## Test architecture

Tests live with their owning package:

- exact PDU/MD4/CRC known-answer vectors;
- table and boundary tests for sequence, confirmation, state, configuration, timers, and wraparound;
- deterministic two-node simulations using fake clocks and real protocol processing;
- transport-failure and fixed-buffer exhaustion tests;
- dual-channel duplicate/reordering/diagnostic tests;
- two real UDP processes for both `None` and `Md4Low8` profiles.

The row-level source-to-code-to-test mapping is [din_traceability_matrix.md](din_traceability_matrix.md). Task 4 interoperability results are documented in [task4_interop_report.md](task4_interop_report.md).
