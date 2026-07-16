# RaSTA Protocol in Safe Rust — Setup & Live Demo Guide

A safe, allocation-free, `no_panic`-oriented Rust implementation of the **RaSTA** railway
safety protocol (DIN VDE V 0831-200 / EN 50159). This document is a **complete, step-by-step
guide** for building the project and running the live two-computer demonstration over
**Tailscale** — on **any pairing of operating systems**:

| Server computer | Client computer | Supported |
| --- | --- | --- |
| Linux | Linux | ✅ |
| Windows | Linux | ✅ |
| Linux | Windows | ✅ |
| Windows | Windows | ✅ |

> **Why it works on every combination:** `rasta_node` is a portable Rust program that speaks
> UDP. The **run command is byte-for-byte identical on every operating system.** Only three
> small things differ per OS — how you find an IP, how you open the firewall, and the built
> file's name — and those are collected in the [per-OS quick reference](#per-os-quick-reference).

The protocol core (`rasta-core`) is unconditionally `#![no_std]`, allocation-free, and denies
`unsafe` code; the desktop UDP adapters (`rasta-std`) and the demo CLI (`rasta-node`) are
separate crates layered on top.

---

## Table of contents

1. [What the demo proves (what your professor will see)](#1-what-the-demo-proves)
2. [The one rule that makes it work](#2-the-one-rule-that-makes-it-work-the-mirror-rule)
3. [Prerequisites — install on BOTH computers](#3-prerequisites--install-on-both-computers)
4. [Get the code onto both computers](#4-get-the-code-onto-both-computers)
5. [Build on both computers](#5-build-on-both-computers)
6. [Verify the implementation (Task 3 test suite)](#6-verify-the-implementation-task-3-test-suite)
7. [Sanity check on ONE computer first (loopback)](#7-sanity-check-on-one-computer-first-loopback)
8. [The live demo — two computers over Tailscale](#8-the-live-demo--two-computers-over-tailscale)
9. [Per-OS quick reference](#per-os-quick-reference)
10. [Troubleshooting](#9-troubleshooting)
11. [Project layout & further reading](#10-project-layout--further-reading)
12. [Scope & honesty statement](#11-scope--honesty-statement)

---

## 1. What the demo proves

One computer runs as the **server**, the other as the **client**. When they connect, a full RaSTA
safety handshake and bidirectional exchange takes place in a few seconds:

1. the client opens the connection (`ConnectionRequest` → `ConnectionResponse`),
2. the client sends 3 short application messages (`Hello from A 1/3` …),
3. the server validates and answers each one (`Hello from B 1/3` …),
4. **both directions prove heartbeats** (liveness supervision),
5. the client closes the connection **gracefully** with disconnect reason `0` (user request),
6. **both sides print `[RESULT] PASS`** and exit with code `0`.

It is a short **one-shot** demonstration (a few seconds), *not* a service that stays running.
To run it again, just start the server again, then the client again.

The exact success output is shown in [Section 7](#7-sanity-check-on-one-computer-first-loopback).

---

## 2. The one rule that makes it work (the "mirror rule")

Each side is given **its own address** (`--local`) and **the other side's address** (`--remote`).
The two computers must **mirror** each other:

```
        Computer B (server)                 Computer A (client)
        --local  B_IP:5000                  --local  A_IP:5000
        --remote A_IP:5000                  --remote B_IP:5000
                  ▲                                   ▲
                  └───────── must match ──────────────┘
        (each side's --local == the other side's --remote)
```

Under the hood, each UDP socket is *connected* to exactly one peer address. **If an IP or port is
wrong, packets are silently ignored** — you get no error; the connection simply never comes up and
times out after 15 seconds. Getting the mirror right is the whole game.

> Using the **same port (5000) on both computers is fine** because they are different machines.
> On a *single* machine you must use two different ports (see [Section 7](#7-sanity-check-on-one-computer-first-loopback)).

---

## 3. Prerequisites — install on BOTH computers

You need three things on **each** computer: the **Rust toolchain**, **Git**, and **Tailscale**.
Do this before the lab.

### 3.1 Rust toolchain (required)

Install via **rustup** (the official installer). A recent stable toolchain is required
(**Rust 1.88 or newer**; the project is validated with **1.95**). The code uses the 2024 edition
and if-let chains, so older toolchains will not compile it.

**Windows:**
- Download and run `rustup-init.exe` from <https://www.rust-lang.org/tools/install>.
- Accept the default installation. If prompted, install the *Microsoft C++ Build Tools*
  (the Rust installer links against the MSVC linker).
- Close and reopen your terminal (PowerShell) afterwards.

**Linux:**
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# then reload your shell, or:
source "$HOME/.cargo/env"
```
On most distros you also need a C linker/toolchain: `sudo apt install build-essential`
(Debian/Ubuntu/Kali) or `sudo pacman -S base-devel` (Arch).

**Verify (both OSes):**
```bash
cargo --version      # expect 1.88.0 or newer
rustc --version
```

> The Rust **node** has **no external C dependencies** — no libsodium, no CMake. The Rust
> toolchain is all you need to build and run the demo.

### 3.2 Git (to fetch the code)

- **Windows:** install *Git for Windows* from <https://git-scm.com/download/win>.
- **Linux:** `sudo apt install git` or `sudo pacman -S git`.

(If you receive the project as a `.zip` instead, Git is optional — see
[Section 4](#4-get-the-code-onto-both-computers).)

### 3.3 Tailscale (for the cross-computer demo)

Tailscale gives each computer a fixed `100.x.x.x` address and builds an encrypted tunnel
between them, so the demo works **even if the two computers are on different networks or behind
NAT**, with no router configuration. A free personal account is enough.

- **Windows:** download and install from <https://tailscale.com/download/windows>.
- **Linux:**
  ```bash
  curl -fsSL https://tailscale.com/install.sh | sh
  ```
  (or `sudo apt install tailscale` / `sudo pacman -S tailscale`).

You will sign in and bring it up during the demo in [Section 8](#8-the-live-demo--two-computers-over-tailscale).
**Both computers must sign in to the SAME Tailscale account** (the same "tailnet").

---

## 4. Get the code onto both computers

Put the **same source revision** on both machines.

**With Git (recommended):**
```bash
git clone https://github.com/iheb-inoublii/RaSTA-Protocol-using-rust.git
cd RaSTA-Protocol-using-rust
```

**Without Git:** copy the project folder (or the provided `.zip`, unzipped) to both computers.
The two copies must be identical.

All commands in this guide are run **from the project root** (the folder containing `Cargo.toml`).

---

## 5. Build on both computers

From the project root on each computer:

```bash
cargo build -p rasta-node --release --bin rasta_node
```

The first build downloads dependencies and takes a minute or two; later builds are instant.

The examples in this guide use `cargo run …`, which builds **and** runs in one step, so you can
even skip this explicit build. To run the built file directly instead, its path is:

- **Windows:** `.\target\release\rasta_node.exe`
- **Linux:** `./target/release/rasta_node`

---

## 6. Verify the implementation (Task 3 test suite)

Before the live demo, prove the protocol implementation is correct. From the project root:

```bash
cargo test --workspace --all-targets --all-features
```

**Expected result (verified on this project):**

```
test result: ok. 201 passed; 0 failed  (rasta-core   — protocol engine)
test result: ok.   5 passed; 0 failed  (rasta-node   — CLI)
test result: ok.   1 passed; 0 failed  (rasta-platform)
test result: ok.  20 passed; 0 failed  (rasta-std    — UDP/desktop adapters)
──────────────────────────────────────
227 tests passed, 0 failed
```

These tests exercise the RaSTA state machine, sequence-number and confirmation handling,
retransmission and disconnection paths, the safety-code (MD4) and redundancy layers, and the
fixed-memory buffers.

The full quality gate (identical on Windows and Linux) is:

```bash
cargo fmt --all -- --check                                          # formatting
cargo check --workspace --all-targets --all-features                # compiles
cargo test  --workspace --all-targets --all-features                # 227 pass
cargo clippy --workspace --all-targets --all-features -- -D warnings # zero lint warnings
cargo test  --workspace --all-targets --all-features --release      # pass in release
cargo check -p rasta-core     --no-default-features                 # core builds no_std
cargo check -p rasta-platform --no-default-features                 # platform builds no_std
```

> **Windows-only convenience runner.** On Windows, `scripts\run_all_local_tests.ps1` additionally
> starts two independent UDP processes (for `None` and `Md4Low8` safety modes), requires payloads
> and heartbeats in both directions, requires a graceful reason-0 close, and writes timestamped
> logs to `test-logs\`:
> ```powershell
> powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_all_local_tests.ps1 -BasePort 48500
> ```
> On **Linux**, use `cargo test …` above plus the manual two-terminal pair in
> [Section 7](#7-sanity-check-on-one-computer-first-loopback).

---

## 7. Sanity check on ONE computer first (loopback)

Before dealing with two machines, prove the demo works on a **single** computer using the
loopback address `127.0.0.1`. This confirms the software is fine, so any later problem between two
machines is **network/Tailscale**, not the program.

Open **two terminals** in the project folder.

**Terminal 1 — server (start this first):**
```bash
cargo run -p rasta-node --release -- --role server --local 127.0.0.1:6000 --remote 127.0.0.1:5000
```

**Terminal 2 — client (start second):**
```bash
cargo run -p rasta-node --release -- --role client --local 127.0.0.1:5000 --remote 127.0.0.1:6000
```

> Here the two ports differ (5000 vs 6000) because both programs share **one** machine.

**Expected client output (this is real, captured output):**

```
[LOG] Starting RaSTA endpoint: Client
[LOG] Local UDP: 127.0.0.1:5000
[LOG] Remote UDP: 127.0.0.1:6000
[LOG] Protocol version: 0303
[LOG] Safety code: Md4Low8
[LOG] Timers: T_MAX=5000ms, T_H=500ms, T_SEQ=100ms; N_DIAGNOSE=20 messages
[LOG] Client sent ConnectionRequest
[LOG] State Changed: Opening -> Up
[LOG] Client sent payload 1: 'Hello from A 1/3'
[LOG] Client received payload 1: 'Hello from B 1/3'
[LOG] Client sent payload 2: 'Hello from A 2/3'
[LOG] Client received payload 2: 'Hello from B 2/3'
[LOG] Client sent payload 3: 'Hello from A 3/3'
[LOG] Client received payload 3: 'Hello from B 3/3'
[LOG] Heartbeats observed: sent=2, received=1
[LOG] Graceful disconnect sent with reason 0
[RESULT] PASS: client completed bidirectional exchange
```

The server prints the symmetric block and ends with:

```
[LOG] State Changed: Up -> Closed
[LOG] Graceful disconnect received with reason 0
[RESULT] PASS: server completed bidirectional exchange
```

**Both terminals must print `[RESULT] PASS` and exit with code 0.** If this works, you are ready
for the two-computer demo.

---

## 8. The live demo — two computers over Tailscale

Now connect **two separate computers** (any OS pairing). Computer **A** is the client, computer
**B** is the server.

### 8.1 Bring Tailscale up on both computers

- **Windows:** open the Tailscale app from the tray and **Log in** with your account.
- **Linux:**
  ```bash
  sudo systemctl enable --now tailscaled   # start the service (once)
  sudo tailscale up                        # prints a login URL — open it and sign in
  ```

**Sign in to the SAME account on both computers.** Afterwards both appear in the same tailnet.

### 8.2 Get each computer's Tailscale IP

Run this **on each computer** (same command on every OS):

```bash
tailscale ip -4
```

It prints that computer's `100.x.x.x` address. Write both down:

- `A_IP` = the **client** computer's Tailscale IP
- `B_IP` = the **server** computer's Tailscale IP

(`tailscale status` lists every device in your tailnet with its `100.x` address.)

### 8.3 Confirm the tunnel works

From either computer, ping the other over Tailscale:

```bash
tailscale ping <the-other-computer's-100.x.x.x>
```

You should get replies ("direct" or "via DERP" — both are fine). **If this fails, fix Tailscale
first** — `rasta_node` cannot work until the tunnel is up.

### 8.4 Firewall

- **Windows:** Tailscale automatically allows incoming traffic from your own tailnet, so you
  normally **don't need a firewall rule**. If Step 8.6 times out, add the fallback rule from the
  [per-OS quick reference](#per-os-quick-reference).
- **Linux:** if a firewall is active (`ufw`/`firewalld`), allow the Tailscale interface:
  ```bash
  sudo ufw allow in on tailscale0
  ```
  If no firewall is running, there is nothing to do.

### 8.5 Start the SERVER (computer B) first

On computer **B**, using the Tailscale IPs from Step 8.2:

```bash
cargo run -p rasta-node --release -- --role server --local B_IP:5000 --remote A_IP:5000
```

It prints its configuration and then waits:

```
[LOG] Server opened and is waiting in Down
```

Leave it running.

> **Start the server first, but the *client* sends the first protocol packet.** That first packet
> is what opens NAT for the reply path, which is why the client must be the one to initiate.

### 8.6 Start the CLIENT (computer A)

On computer **A**:

```bash
cargo run -p rasta-node --release -- --role client --local A_IP:5000 --remote B_IP:5000
```

### 8.7 Success

After a moment **both** computers print their PASS line:

```
[RESULT] PASS: client completed bidirectional exchange     ← on computer A
[RESULT] PASS: server completed bidirectional exchange     ← on computer B
```

That is a successful RaSTA connection between two computers over Tailscale. 🎉

> You do **not** need to set IDs or any other options — the client and server defaults are already
> compatible (the client automatically takes the lower RaSTA ID, the server the higher). Keep it to
> `--role`, `--local`, `--remote`.

### Worked example

Say `tailscale ip -4` gave **server B = `100.101.102.10`** and **client A = `100.101.102.20`**:

**Server (B), first:**
```bash
cargo run -p rasta-node --release -- --role server --local 100.101.102.10:5000 --remote 100.101.102.20:5000
```

**Client (A), second:**
```bash
cargo run -p rasta-node --release -- --role client --local 100.101.102.20:5000 --remote 100.101.102.10:5000
```

### Alternative: same local network (no Tailscale)

If both computers are on the **same** Wi-Fi/LAN, you can skip Tailscale: find each machine's local
IP (Windows `ipconfig` → IPv4 Address; Linux `hostname -I`), **open UDP 5000 inbound** on both (see
the [quick reference](#per-os-quick-reference)), and run the same server-then-client commands using
the local IPs. Tailscale is recommended for the demo because it removes all NAT/firewall headaches.

---

## Per-OS quick reference

The `rasta_node` **run command is identical on every OS.** Only these differ:

| Task | Windows | Linux |
| --- | --- | --- |
| Tailscale IP | `tailscale ip -4` | `tailscale ip -4` |
| Local (LAN) IP | `ipconfig` → IPv4 Address | `hostname -I` or `ip -4 addr` |
| Open UDP 5000 (fallback / LAN) | `New-NetFirewallRule -DisplayName "RaSTA UDP 5000" -Direction Inbound -Protocol UDP -LocalPort 5000 -Action Allow` | `sudo ufw allow 5000/udp` |
| Allow Tailscale interface | (usually automatic) | `sudo ufw allow in on tailscale0` |
| See who is listening on 5000 | `netstat -ano -p udp \| findstr 5000` | `ss -lunp \| grep 5000` |
| Built binary path | `.\target\release\rasta_node.exe` | `./target/release/rasta_node` |
| `rasta_node` run command | **identical** | **identical** |

---

## 9. Troubleshooting

**It hangs, then says `run timeout after 15000 ms`.** The two sides are not reaching each other.
Check, in order:
1. **Tailscale is up on both:** `tailscale status` lists both devices and `tailscale ping <peer>`
   gets replies. If not, fix Tailscale first.
2. **The mirror rule** ([Section 2](#2-the-one-rule-that-makes-it-work-the-mirror-rule)): server
   `--remote` must equal the client's `--local`, and vice versa. One wrong digit means silence, not
   an error.
3. **Right IPs:** use the `100.x.x.x` values from `tailscale ip -4`, not the LAN IPs.
4. **Server started first?** Start the server before the client.
5. **Firewall** (fallback): allow UDP 5000 / the `tailscale0` interface on both.

**`ping` / `tailscale ping` works but the demo still fails.** Ping only proves the tunnel/routing.
It does *not* prove the addresses mirror correctly or that the port is reachable. Trust the
`[RESULT]` line, not the ping.

**"Address already in use" / bind error.** Something else uses that port, or a previous run did not
exit. Close the old process, or pick another port — but change it **on both sides** so the mirror
still matches.

**Watch the packets (Linux debugging):** `sudo tcpdump -n -i any 'udp port 5000'`. Do **not** run
`nc` on port 5000 while `rasta_node` is using it — it will steal the datagrams.

---

## 10. Project layout & further reading

```text
crates/rasta-platform   no_std transport / clock / timer / diagnostic traits
          ▲
          │
crates/rasta-core       no_std RaSTA Safety-Retransmission + Redundancy engine, fixed buffers
          ▲
          │
crates/rasta-std        UDP / desktop implementations of the platform traits
          ▲
          │
apps/rasta-node         command-line demo endpoint (parsing + wiring only)
```

- **[docs/architecture.md](docs/architecture.md)** — dependency rationale, protocol flow, test design.
- **[docs/din_traceability_matrix.md](docs/din_traceability_matrix.md)** — mapping of the
  implementation to the normative DIN VDE V 0831-200 clauses.
- **[docs/cross_machine_interop_guide.md](docs/cross_machine_interop_guide.md)** — extended notes
  on cross-machine operation.
- **[CONNECT_TWO_DEVICES.md](CONNECT_TWO_DEVICES.md)** — the two-devices walkthrough on its own
  (the same procedure as [Section 8](#8-the-live-demo--two-computers-over-tailscale)).

**Full CLI reference:** `cargo run -p rasta-node --bin rasta_node -- --help`. Every flag after
`--role/--local/--remote` is optional; the defaults form a working, compatible client/server pair.

---

## 11. Scope & honesty statement

This is university project code for a Security Engineering Lab — **not** a SIL certification or a
product-level declaration of DIN conformity.

- **Implemented and verified here (Task 3):** the RaSTA Safety-Retransmission and Redundancy layers
  in safe, allocation-free `no_std` Rust, with **227 automated tests passing** and a working
  two-process / two-computer UDP demonstration (this guide).
- **Interoperability against a second, independent implementation** (the C `librasta`) is handled
  by a **separate** test harness and documented separately; it is **not** part of this cross-machine
  demo and is not claimed here.

Every command and every result shown in this document was executed and verified on this codebase.
