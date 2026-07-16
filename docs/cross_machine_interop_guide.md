# Cross-Machine Interoperability Guide

**Windows (Rust `rasta_node`) ⇄ Linux (C `librasta`) over a real network**

The in-repo harnesses (`scripts/run_librasta_interop.sh`,
`scripts/run_librasta_fault_interop.sh`) run both endpoints on `127.0.0.1`. This
guide adapts that proven setup to two physical machines: the Rust node on
**Windows**, the librasta peer on **Linux**, talking over UDP with their real IP
addresses. **No source-code change is required** — the Rust node is pure,
portable `std` code (`std::net::UdpSocket`), and every address is a CLI argument
or a config value.

Throughout, substitute your real addresses:

| Placeholder | Meaning | Example |
| --- | --- | --- |
| `WIN_IP` | Windows machine's LAN IP (where `rasta_node.exe` runs) | `192.168.1.10` |
| `LIN_IP` | Linux machine's LAN IP (where `librasta` runs) | `192.168.1.20` |

Find them with `ipconfig` (Windows) and `ip addr` / `hostname -I` (Linux). Both
machines must be able to reach each other (same LAN/VPN; `ping` each way first).

---
## 0. The one rule that breaks everything if ignored

RaSTA endpoints **only accept datagrams from the exact peer addres\target\release\rasta_node.exe --role server `s they are
configured with**, and each endpoint **sends from its own bound address**. So the
four addresses must line up precisely and be *routable* IPs (not `127.0.0.1`, not
`0.0.0.0`):

```
Rust node  --local  WIN_IP:<nodePort>     (binds here, sends from here)
Rust node  --remote LIN_IP:<librastaPort> (accepts ONLY from here)

librasta   RASTA_REDUNDANCY_CONNECTIONS        = { "LIN_IP:<librastaPort>" }  (binds/sends)
librasta   RASTA_REMOTE_REDUNDANCY_CONNECTIONS = { "WIN_IP:<nodePort>" }      (accepts ONLY from here)
```

The Rust adapter calls `UdpSocket::connect(remote)`, so the OS itself drops any
datagram whose source is not `--remote`. If addresses are mismatched you get a
silent hang ending in `SafetyTimeout` — see Troubleshooting.

---

## 1. One-time setup

### Windows machine (Rust node)

1. Install Rust: <https://rustup.rs> (the MSVC toolchain is fine).
2. Build the node from the repo root:
   ```powershell
   cargo build --release --bin rasta_node
   ```
   Binary: `target\release\rasta_node.exe`. (Do **not** pass `--features std`;
   the node depends on `rasta-std` unconditionally.)
3. Open a firewall hole for the node's UDP port (run PowerShell as Admin):
   ```powershell
   New-NetFirewallRule -DisplayName "RaSTA node UDP 47000" -Direction Inbound `
     -Protocol UDP -LocalPort 47000 -Action Allow
   ```

### Linux machine (librasta peer)

1. Build the pinned librasta once (needs cmake, gcc, libsodium):
   ```bash
   bash scripts/build_librasta.sh      # produces external/librasta/build/rcat_udp
   ```
2. Allow the librasta UDP port through the firewall, e.g.:
   ```bash
   sudo ufw allow 47001/udp            # or an equivalent iptables rule
   ```

---

## 2. Case A — Rust client (Windows) → librasta server (Linux)

The lower RaSTA ID (`0x60`) is the client; the higher (`0x61`) is the server.

### 2.1 Linux: prepare the server config and start librasta

Copy `interop/librasta/c1_server_none.cfg` to a working file and edit the two
address lines (leave everything else — IDs, timers, version `0303` — as is):

```ini
RASTA_REDUNDANCY_CONNECTIONS        = {"LIN_IP:47001"}
RASTA_REMOTE_REDUNDANCY_CONNECTIONS = {"WIN_IP:47000"}
```

Then run the librasta server, feeding it three application messages on stdin:

```bash
cd /path/to/repo
mkdir -p run-c1 && cp interop/librasta/c1_server_none.cfg run-c1/rasta_server_local.cfg
# ... edit run-c1/rasta_server_local.cfg with LIN_IP / WIN_IP as above ...
cd run-c1
{ sleep 1; printf 'Hello from B 1/3\n'; sleep 0.4; printf 'Hello from B 2/3\n'; \
  sleep 0.4; printf 'Hello from B 3/3\n'; sleep 4; } | ../external/librasta/build/rcat_udp r
```

### 2.2 Windows: start the Rust client

In PowerShell on the Windows machine, from the repo root:

```powershell
.\target\release\rasta_node.exe `
  --role client `
  --local  WIN_IP:47000 `
  --remote LIN_IP:47001 `
  --sender-id 0x60 --remote-id 0x61 --initial-seq 100 `
  --safety-code none --md4-initial-value 0123456789abcdeffedcba9876543210 `
  --redundancy none `
  --t-max 5000 --heartbeat 500 --t-seq 100 `
  --n-diagnose 40 --n-send-max 10 `
  --message-count 3 --disconnect-delay-ms 1200 --run-timeout-ms 20000
```

Start the Linux server **first**, then the Windows client within a second or two.

### 2.3 Success criteria

The Windows node prints (and exits `0`):

```
[LOG] State Changed: Opening -> Up
[LOG] Client sent payload 1..3: 'Hello from A n/3'
[LOG] Client received payload 1..3: 'Hello from B n/3'
[LOG] Heartbeats observed: sent=.., received=..
[LOG] Graceful disconnect sent with reason 0
[RESULT] PASS: client completed bidirectional exchange
```

That confirms: connection setup + version `0303`, bidirectional data, heartbeats
both directions, and reason-0 graceful teardown — across machines.

---

## 3. Case B — librasta client (Linux) → Rust server (Windows)

Now the Rust node is the **server** and librasta is the client. Use
`interop/librasta/c2_client_none.cfg`, editing its address lines to:

```ini
RASTA_REDUNDANCY_CONNECTIONS        = {"LIN_IP:47020"}
RASTA_REMOTE_REDUNDANCY_CONNECTIONS = {"WIN_IP:47021"}
```

Windows (start the server first this time):

```powershell
.\target\release\rasta_node.exe `
  --role server `
  --local  WIN_IP:47021 `
  --remote LIN_IP:47020 `
  --sender-id 0x61 --remote-id 0x60 --initial-seq 500 `
  --safety-code none --redundancy none `
  --t-max 5000 --heartbeat 500 --t-seq 100 `
  --n-diagnose 40 --n-send-max 10 `
  --message-count 3 --disconnect-delay-ms 1200 --run-timeout-ms 20000
```

Linux:

```bash
mkdir -p run-c2 && cp interop/librasta/c2_client_none.cfg run-c2/rasta_client_local.cfg
# edit run-c2/rasta_client_local.cfg with LIN_IP:47020 / WIN_IP:47021
cd run-c2
{ sleep 1; printf 'Hello from A 1/3\n'; sleep 0.4; printf 'Hello from A 2/3\n'; \
  sleep 0.4; printf 'Hello from A 3/3\n'; sleep 3; } | ../external/librasta/build/rcat_udp s
```

Success: the Windows server prints `[RESULT] PASS: server completed bidirectional
exchange` and exits `0`.

---

## 4. Enabling the MD4 safety code

Both peers must select identical safety settings.

- Rust node: add `--safety-code md4low8` (the 8-byte lower-half MD4). The
  `--md4-initial-value 0123456789abcdeffedcba9876543210` is already the matching
  value for librasta's `c*_*_md4.cfg` configs.
- librasta: use the `c1_server_md4.cfg` / `c2_client_md4.cfg` configs (they set
  `RASTA_SR_CHECKSUM_LEN` and the MD4 key), again editing only the two address
  lines.

Both directions were confirmed working with MD4 on localhost (report §2, C1b/C2b).

---

## 5. Fault-injection across machines (optional)

The loss / reordering / timeout tests use `interop/fault_proxy.py` (pure Python,
runs on either OS). To insert it between two physical machines, run the proxy on
one host (say Linux) and point **both** peers at the proxy instead of at each
other:

```bash
python3 interop/fault_proxy.py \
  --a2b-listen LIN_IP:48001 --librasta LIN_IP:48002 \
  --b2a-listen LIN_IP:48003 --node    WIN_IP:48000 \
  --fault drop:Data:1:b2a
```

Then set the Windows node `--remote LIN_IP:48001` and librasta's
`RASTA_REMOTE_REDUNDANCY_CONNECTIONS = {"LIN_IP:48003"}` /
`RASTA_REDUNDANCY_CONNECTIONS = {"LIN_IP:48002"}`, with the node `--local
WIN_IP:48000`. See `scripts/run_librasta_fault_interop.sh` for the exact
wiring and the four scenario fault specs (`reorder:Data:1:b2a`,
`drop:Data:1:b2a`, `mute:any:5:b2a`). Note the documented discrepancy **D2**
(report §4): under loss of a librasta-originated PDU, librasta does not
retransmit it — a librasta bug, not a node issue.

---

## 6. Troubleshooting

| Symptom | Cause & fix |
| --- | --- |
| Node hangs then errors `SafetyTimeout` / `run timeout`; never reaches `Up` | Addresses don't line up, or a firewall drops the UDP. Verify all four addresses (§0) use real IPs and that the node's `--remote` is *exactly* librasta's `RASTA_REDUNDANCY_CONNECTIONS`, and librasta's `RASTA_REMOTE_REDUNDANCY_CONNECTIONS` is *exactly* the node's `--local`. Confirm `ping` both ways and that UDP `47000`/`47001` are open on each host. |
| librasta log shows no `Received ConnectionRequest` | Its inbound datagrams arrive from an unexpected source (wrong `RASTA_REMOTE_REDUNDANCY_CONNECTIONS`) so it drops them. Fix the address. |
| Establishes, then drops after a few seconds on a slow/WAN link | Real network latency exceeds the timers. Raise `--t-max` (node) and `RASTA_T_MAX` (librasta) together, and `--run-timeout-ms`. |
| Version rejected | Both sides must offer/accept `0303` (node emits it; librasta's `RASTA_ACCEPTED_VERSIONS = {"0303"}`). |
| Checksum/type errors | The safety-code selection differs. Use `none` on both, or `md4low8` + the same `--md4-initial-value` on both. Keep `--redundancy none` unless you also set librasta's CRC type. |

No wall-clock synchronization between the machines is needed: RaSTA carries
relative timestamps and each endpoint translates the peer's timebase into its
own (the node's `remote_clock_offset` path). Only `T_MAX` must be generous
enough for the real round-trip time.

---

## 7. What this proves vs. the localhost harnesses

The localhost harnesses already established protocol compatibility with byte-level
evidence (report §2–§3b). Running the same configurations across two physical
machines additionally exercises the real UDP path (MTU, latency, OS socket
buffers, firewalls) and is the setup to use for a demonstration or a
safety-argument capture. Everything else — the pass criteria, the payloads, the
IDs, the timers, discrepancies D1/D2 — is identical to the in-repo evidence.
