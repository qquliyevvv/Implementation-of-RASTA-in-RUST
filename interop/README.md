# Rust ↔ Librasta interoperability

## Current status

As of 2026-07-15, the four base interoperability cases were **EXECUTED and PASSED**
on a native Linux host (x86-64, rustc/cargo 1.95.0). `librasta` was rebuilt from the
pinned revision and the harness produced timestamped logs, byte-level payload traces,
and zero exit codes under `test-logs/librasta-<timestamp>/`. See the full analysis in
[`docs/task4_interop_report.md`](../docs/task4_interop_report.md).

| Evidence | Status |
| --- | --- |
| Rust client → Librasta server, checksum none | **PASS** |
| Rust client → Librasta server, MD4 lower 8 | **PASS** |
| Librasta client → Rust server, checksum none | **PASS** |
| Librasta client → Rust server, MD4 lower 8 | **PASS** |
| Reordering recovery vs librasta (F1) | **PASS** |
| Peer-silence / heartbeat timeout vs librasta (F3) | **PASS** |
| Loss detection + retransmission request (F2) | **PASS** (recovery blocked by D2) |
| External peer termination timeout | see F3 |
| Reconnect using the same external peers | NOT RUN |
| Packet capture | NOT RUN |

Base cases: `scripts/run_librasta_interop.sh`. Fault-injection vs librasta
(loss/reorder/duplicate/delay/timeout via `interop/fault_proxy.py`):
`scripts/run_librasta_fault_interop.sh`. Full retransmission recovery between two
Rust nodes (`Data→RetrReq→RetrResp→RetrData`, incl. double-loss): `scripts/run_rust_fault_interop.sh`.
Dual-channel redundancy: run `rasta_node` with `--local-b`/`--remote-b` + `--redundancy crc32b`.
See report §3b/§4.
To run across two physical machines (e.g. Rust node on Windows, librasta on Linux), see
[`docs/cross_machine_interop_guide.md`](../docs/cross_machine_interop_guide.md).
Two discrepancies documented: D1 (benign — librasta's `rcat` carries the line's trailing
newline as payload) and D2 (librasta answers a correct RetransmissionRequest with an empty
response and does not replay the lost PDU — needs follow-up on librasta's C serving code).

## Automated fail-fast command

After installing a WSL distribution with Rust, CMake, Git, a C compiler, and GNU `timeout`, run from Windows PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_librasta_interop.ps1
```

Or from a Linux/WSL shell in the repository root:

```bash
bash scripts/run_librasta_interop.sh
```

The runner builds the exact pinned C revision, builds a Linux Rust endpoint in `target-librasta-interop/`, executes C1 and C2 first with no SR checksum and then with the required eight-byte MD4 code, exchanges three messages in both directions, checks heartbeat evidence, graceful disconnect, logs, and exit codes, and writes a timestamped directory under `test-logs/`. Missing output or a generic timeout is a failure.

## Exact C1 command — Rust client to Librasta server

The automated NONE case performs the equivalent of these two terminals.

Terminal 1, Linux/WSL:

```bash
bash scripts/build_librasta.sh
mkdir -p test-logs/manual-c1-none
cp interop/librasta/c1_server_none.cfg test-logs/manual-c1-none/rasta_server_local.cfg
cd test-logs/manual-c1-none
{ sleep 1; printf 'Hello from B 1/3\n'; sleep 0.4; printf 'Hello from B 2/3\n'; sleep 0.4; printf 'Hello from B 3/3\n'; sleep 4; } | timeout 25s ../../external/librasta/build/rcat_udp r
```

Terminal 2, Linux/WSL repository root:

```bash
CARGO_TARGET_DIR=target-librasta-interop cargo build --features std --bin rasta_node
timeout 25s target-librasta-interop/debug/rasta_node --role client --local 127.0.0.1:47000 --remote 127.0.0.1:47001 --sender-id 0x60 --remote-id 0x61 --initial-seq 100 --safety-code none --md4-initial-value 0123456789abcdeffedcba9876543210 --redundancy none --t-max 5000 --heartbeat 500 --t-seq 100 --n-diagnose 200 --n-send-max 10 --message-count 3 --disconnect-delay-ms 1200 --run-timeout-ms 20000
```

For the MD4 case use `c1_server_md4.cfg`, ports `47010`/`47011`, and `--safety-code md4low8`.

## Exact C2 command — Librasta client to Rust server

Terminal 1, Linux/WSL repository root:

```bash
CARGO_TARGET_DIR=target-librasta-interop cargo build --features std --bin rasta_node
timeout 25s target-librasta-interop/debug/rasta_node --role server --local 127.0.0.1:47021 --remote 127.0.0.1:47020 --sender-id 0x61 --remote-id 0x60 --initial-seq 500 --safety-code none --md4-initial-value 0123456789abcdeffedcba9876543210 --redundancy none --t-max 5000 --heartbeat 500 --t-seq 100 --n-diagnose 200 --n-send-max 10 --message-count 3 --disconnect-delay-ms 1200 --run-timeout-ms 20000
```

Terminal 2, Linux/WSL:

```bash
mkdir -p test-logs/manual-c2-none
cp interop/librasta/c2_client_none.cfg test-logs/manual-c2-none/rasta_client_local.cfg
cd test-logs/manual-c2-none
{ sleep 1; printf 'Hello from A 1/3\n'; sleep 0.4; printf 'Hello from A 2/3\n'; sleep 0.4; printf 'Hello from A 3/3\n'; sleep 3; } | timeout 25s ../../external/librasta/build/rcat_udp s
```

For the MD4 case use `c2_client_md4.cfg`, ports `47030`/`47031`, and `--safety-code md4low8` on Rust.

## Pass criteria

A pass requires all of the following, not merely running processes:

- both endpoints establish `Up`;
- exact payloads 1–3 arrive in each direction;
- the Rust log records sent and received heartbeats;
- reason-0 graceful disconnection is observed;
- both process exit codes are zero;
- the selected config and full logs are retained.

External timeout, reconnect, deliberate loss/reordering, and a packet capture remain separate required evidence before physical-simulator readiness can be claimed.
