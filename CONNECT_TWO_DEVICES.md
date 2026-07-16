# Connecting Two Computers in the Lab (over Tailscale)

How to run the RaSTA demo node (`rasta_node`) on **two different computers** and have them talk
to each other **over Tailscale**.

**Tailscale is the recommended method for the live demo** — it gives each computer a fixed
`100.x.x.x` address and builds an encrypted tunnel between them, so it works **even if the two
computers are on different networks or behind NAT**, with no router configuration. A plain
same-network (LAN) method is included at the end as an alternative.

Everything here works for any pairing — **Windows ⇄ Windows, Windows ⇄ Linux, Linux ⇄ Linux** —
because the `rasta_node` command is identical on every operating system. Only three small things
differ per OS (finding an IP, firewall, the built file name); those are in the
[quick reference table](#quick-reference-per-os).

---

## What actually happens

One computer runs as the **server**, the other as the **client**. When they connect:

1. the client sends 3 short messages (`Hello from A 1/3` …),
2. the server answers each one (`Hello from B 1/3` …),
3. both sides prove heartbeats in both directions,
4. the client closes the connection gracefully,
5. **both sides print `[RESULT] PASS`** and exit.

It's a short one-shot demo (a few seconds), **not** a service that keeps running. To run it
again, just start the server again, then the client again.

> ⚠️ **The old top-level README is out of date.** It shows a command like `rasta-node A <ip>`
> with fixed ports 5000/6000/5001/6001. **That syntax no longer exists.** The real command uses
> `--role`, `--local`, and `--remote`, exactly as shown here. Follow this guide.

---

## The one rule that makes it work (read this)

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

With Tailscale, `A_IP` and `B_IP` are the two computers' **Tailscale IPs** (`100.x.x.x`).

Under the hood each socket is *connected* to exactly one peer address, so **if an IP or port is
wrong, packets are silently ignored** — you won't get an error, the connection just never comes
up and eventually times out. Getting the mirror right is the whole game.

Using the **same port number (5000) on both computers is fine** because they are different
machines. (On one single machine you'd need two different ports — see Step 0.)

---

## Prerequisites (do this on BOTH computers, before the lab)

- **Rust toolchain** installed (`rustc` + `cargo`), recent stable (1.88 or newer; validated with
  1.95). Check with `cargo --version`.
- The **same copy of this project** (same source revision) on both computers.
- A **Tailscale account** (a free personal account is enough), and Tailscale installed on both
  computers — see Step A1. Both computers must be signed in to the **same** Tailscale account
  (the same "tailnet").

---

## Step 0 — Sanity check on ONE computer first (do this once, at home)

Before dealing with two machines, prove the build and the commands work on a single computer
using the loopback address `127.0.0.1`. Open **two terminals** in the project folder.

**Terminal 1 — server (start this first):**

```
cargo run -p rasta-node --release -- --role server --local 127.0.0.1:6000 --remote 127.0.0.1:5000
```

**Terminal 2 — client:**

```
cargo run -p rasta-node --release -- --role client --local 127.0.0.1:5000 --remote 127.0.0.1:6000
```

Both terminals should end with `[RESULT] PASS`. (Here the two ports differ, 5000 vs 6000,
because both programs share one machine.) If this works, the software is fine, and any problem
between two machines is **network/Tailscale**, not the program.

---

## Step 1 — Build on BOTH computers

In the project folder on each computer:

```
cargo build -p rasta-node --release --bin rasta_node
```

The examples below use `cargo run …`, which builds-and-runs in one step, so you can even skip
this. (To run the built file directly, see the [quick reference table](#quick-reference-per-os).)

---

# Method A — Over Tailscale (recommended for the demo)

## A1. Install Tailscale on both computers

- **Windows:** download and install from <https://tailscale.com/download/windows>.
- **Linux:** `curl -fsSL https://tailscale.com/install.sh | sh`
  (or use your distro's package, e.g. `sudo apt install tailscale` / `sudo pacman -S tailscale`).

## A2. Sign in and bring Tailscale up (both computers)

- **Windows:** open the Tailscale app from the tray and **Log in** with your account.
- **Linux:**

  ```
  sudo tailscale up
  ```

  This prints a login URL — open it in a browser and sign in. On Linux you may also need to
  start the service first: `sudo systemctl enable --now tailscaled`.

**Sign in to the SAME account on both computers.** After this, both appear in the same tailnet.

## A3. Get each computer's Tailscale IP

Run this **on each computer** (same command on every OS):

```
tailscale ip -4
```

It prints that computer's Tailscale address, e.g. `100.101.102.10`. Note both down:

- `A_IP` = the **client** computer's Tailscale IP
- `B_IP` = the **server** computer's Tailscale IP

(You can also see everything at once with `tailscale status`, which lists every device in your
tailnet and its `100.x` address.)

## A4. Confirm the two computers can reach each other

From either computer, ping the other over Tailscale:

```
tailscale ping <the-other-computer's-100.x.x.x>
```

You should get replies (it will say "direct" or "via DERP" — both are fine). If this works, the
tunnel is up. If it doesn't, fix Tailscale first (both signed in, same account, `tailscale status`
shows both) — `rasta_node` can't work until this does.

## A5. Firewall

- **Windows:** Tailscale automatically allows incoming connections from your own tailnet, so you
  normally **don't need to add a firewall rule**. If Step A7/A8 times out, add the rule from the
  [quick reference table](#quick-reference-per-os) as a fallback.
- **Linux:** if a firewall is active (`ufw`/`firewalld`), allow the Tailscale interface:

  ```
  sudo ufw allow in on tailscale0        # ufw (Ubuntu/Kali)
  ```

  If no firewall is running, there's nothing to do.

## A6. Start the SERVER (computer B) first

On computer **B**, using the Tailscale IPs from Step A3:

```
cargo run -p rasta-node --release -- --role server --local B_IP:5000 --remote A_IP:5000
```

It prints its configuration and then waits:

```
[LOG] Server opened and is waiting in Down
```

Leave it running.

## A7. Start the CLIENT (computer A)

On computer **A**:

```
cargo run -p rasta-node --release -- --role client --local A_IP:5000 --remote B_IP:5000
```

## A8. Success

After a moment **both** computers print:

```
[RESULT] PASS: client completed bidirectional exchange     ← on computer A
[RESULT] PASS: server completed bidirectional exchange     ← on computer B
```

That's a successful RaSTA connection between two computers over Tailscale. 🎉

> You do **not** need to set IDs or any other options — the client and server defaults are
> already compatible. Keep it to `--role`, `--local`, `--remote`.

## Worked example (Tailscale)

Say `tailscale ip -4` gave you **server B = `100.101.102.10`** and **client A = `100.101.102.20`**:

**Server (B), first:**

```
cargo run -p rasta-node --release -- --role server --local 100.101.102.10:5000 --remote 100.101.102.20:5000
```

**Client (A), second:**

```
cargo run -p rasta-node --release -- --role client --local 100.101.102.20:5000 --remote 100.101.102.10:5000
```

---

# Method B — Same local network (no Tailscale)

Use this method when both computers are connected to the **same Wi-Fi router or wired LAN**.
Tailscale is not required. The RaSTA packets are sent directly between the computers using their
local IPv4 addresses, usually in a range such as `192.168.x.x` or `10.x.x.x`.

This method works for **Windows ⇄ Windows, Windows ⇄ Linux, and Linux ⇄ Linux**.

> Both computers must be able to communicate directly with each other. Some university,
> hotel, public, or guest Wi-Fi networks use **client isolation**, which prevents devices on the
> same Wi-Fi from communicating. In that case, use Tailscale instead.

For the examples below:

- computer **A** is the client;
- computer **B** is the server;
- `A_IP` is the local IPv4 address of computer A;
- `B_IP` is the local IPv4 address of computer B;
- both programs use UDP port `5000`.

---

## B1. Connect both computers to the same network

Connect both computers to the same:

- Wi-Fi network, or
- Ethernet/LAN network.

Do not use:

- `127.0.0.1`;
- a Tailscale `100.x.x.x` address;
- a public Internet IP;
- an address belonging to an inactive adapter;
- a VirtualBox, VMware, Hyper-V, Docker, or VPN adapter unless both systems actually communicate
  through that adapter.

---

## B2. Find the local IPv4 address of each computer

### Windows

Open Command Prompt or PowerShell:

```powershell
ipconfig
```

Find the adapter currently connected to the network:

- `Wireless LAN adapter Wi-Fi` for Wi-Fi;
- `Ethernet adapter Ethernet` for a wired connection.

Copy its `IPv4 Address`, for example:

```text
IPv4 Address. . . . . . . . . . . : 192.168.1.10
```

Ignore addresses belonging to:

- Tailscale;
- Bluetooth;
- `vEthernet`;
- VirtualBox;
- VMware;
- disconnected adapters.

### Linux

Run:

```bash
hostname -I
```

or:

```bash
ip -4 addr
```

Find the IPv4 address of the active Wi-Fi or Ethernet interface, for example:

```text
192.168.1.20
```

Typical interface names are:

- `wlan0`, `wlp...` for Wi-Fi;
- `eth0`, `enp...` for Ethernet.

Write down both addresses:

```text
A_IP = client computer's local IPv4 address
B_IP = server computer's local IPv4 address
```

The addresses will usually have the same network prefix. For example:

```text
Client A: 192.168.1.10
Server B: 192.168.1.20
```

---

## B3. Check that the computers can reach each other

From computer **A**, ping computer B:

```text
ping B_IP
```

From computer **B**, ping computer A:

```text
ping A_IP
```

Example:

```text
Computer A: ping 192.168.1.20
Computer B: ping 192.168.1.10
```

At least one or both computers should receive replies.

> Windows may block incoming ICMP ping even when UDP communication is possible. Therefore, a
> failed ping on Windows does not always prove that the network is unavailable. However, if both
> directions fail, first check the IP addresses, network connection, firewall, and whether the
> Wi-Fi uses client isolation.

---

## B4. Open UDP port 5000 in the firewall

RaSTA uses UDP. Port `5000` must be allowed inbound on **both computers** because both sides send
and receive protocol messages.

### Windows

Open PowerShell **as Administrator** and run:

```powershell
New-NetFirewallRule -DisplayName "RaSTA UDP 5000" -Direction Inbound -Protocol UDP -LocalPort 5000 -Action Allow
```

To verify that the rule exists:

```powershell
Get-NetFirewallRule -DisplayName "RaSTA UDP 5000"
```

For a temporary lab test, make sure the active Windows network is not configured in a way that
blocks all local-device communication.

### Linux with UFW

Check whether UFW is active:

```bash
sudo ufw status
```

If it is active, allow UDP port 5000:

```bash
sudo ufw allow 5000/udp
```

Verify:

```bash
sudo ufw status
```

### Linux with firewalld

Check whether firewalld is active:

```bash
sudo firewall-cmd --state
```

If it is active:

```bash
sudo firewall-cmd --add-port=5000/udp --permanent
sudo firewall-cmd --reload
```

If no firewall is active, no firewall command is required.

---

## B5. Build the project on both computers

Open a terminal in the project directory containing the workspace `Cargo.toml`.

Run on **both computers**:

```text
cargo build -p rasta-node --release --bin rasta_node
```

Both computers should use the same version of the project.

---

## B6. Start the server on computer B first

On computer **B**, run:

```text
cargo run -p rasta-node --release -- --role server --local B_IP:5000 --remote A_IP:5000
```

Replace `B_IP` and `A_IP` with the real local IPv4 addresses.

Example:

```text
cargo run -p rasta-node --release -- --role server --local 192.168.1.20:5000 --remote 192.168.1.10:5000
```

Wait until the server prints:

```text
[LOG] Server opened and is waiting in Down
```

Leave this terminal running.

---

## B7. Start the client on computer A

After the server is waiting, run on computer **A**:

```text
cargo run -p rasta-node --release -- --role client --local A_IP:5000 --remote B_IP:5000
```

Example:

```text
cargo run -p rasta-node --release -- --role client --local 192.168.1.10:5000 --remote 192.168.1.20:5000
```

The addresses must mirror each other:

```text
Server:
--local  B_IP:5000
--remote A_IP:5000

Client:
--local  A_IP:5000
--remote B_IP:5000
```

In other words:

```text
server --local  == client --remote
server --remote == client --local
```

Using port `5000` on both computers is valid because they are different machines.

---

## B8. Expected successful result

The connection should complete within a few seconds.

On the client:

```text
[RESULT] PASS: client completed bidirectional exchange
```

On the server:

```text
[RESULT] PASS: server completed bidirectional exchange
```

During the test, the program verifies:

1. connection establishment;
2. three messages from the client to the server;
3. three responses from the server to the client;
4. heartbeats in both directions;
5. graceful connection termination.

Both programs exit automatically after the successful test.

---

## Complete worked example

Assume:

```text
Client A, Windows: 192.168.1.10
Server B, Linux:   192.168.1.20
```

### Linux server — start first

```bash
cargo run -p rasta-node --release -- --role server --local 192.168.1.20:5000 --remote 192.168.1.10:5000
```

### Windows client — start second

```powershell
cargo run -p rasta-node --release -- --role client --local 192.168.1.10:5000 --remote 192.168.1.20:5000
```

---

## Running the already-built binary

Instead of `cargo run`, the release binary can be started directly.

### Windows client

```powershell
.\target\release\rasta_node.exe --role client --local A_IP:5000 --remote B_IP:5000
```

### Windows server

```powershell
.\target\release\rasta_node.exe --role server --local B_IP:5000 --remote A_IP:5000
```

### Linux client

```bash
./target/release/rasta_node --role client --local A_IP:5000 --remote B_IP:5000
```

### Linux server

```bash
./target/release/rasta_node --role server --local B_IP:5000 --remote A_IP:5000
```

Running the built binary directly is recommended for a live demonstration because Cargo does not
need to compile or download anything during the test.

---

## Troubleshooting the local-network method

### The program waits and then reports a timeout

Check the following in order:

1. Both computers are connected to the same Wi-Fi/LAN.
2. The server was started before the client.
3. `--local` contains the IP address of the computer on which that command is running.
4. `--remote` contains the IP address of the other computer.
5. The server and client addresses mirror each other.
6. UDP port `5000` is allowed through both firewalls.
7. The selected IP belongs to the active Wi-Fi/Ethernet adapter.
8. The Wi-Fi does not use guest-mode or client isolation.

### `Address already in use`

Another process is already using UDP port 5000.

Windows:

```powershell
netstat -ano -p udp | findstr 5000
```

Linux:

```bash
ss -lunp | grep 5000
```

Close the old process or select another port, such as `5100`. If the port is changed, it must be
changed consistently on both computers:

```text
Server:
--local  B_IP:5100
--remote A_IP:5100

Client:
--local  A_IP:5100
--remote B_IP:5100
```

### Both computers are on the same Wi-Fi but cannot communicate

The network may have **AP isolation/client isolation** enabled. This is common on:

- university Wi-Fi;
- hotel Wi-Fi;
- public Wi-Fi;
- guest networks;
- mobile hotspots with device isolation.

Use a private router, a different hotspot that permits peer-to-peer communication, or
[Method A — Tailscale](#method-a--over-tailscale-recommended-for-the-demo).

### Linux runs inside a virtual machine

Use a **bridged network adapter** if the virtual machine must appear as a separate computer on the
same LAN.

With NAT mode, the VM may not be directly reachable from the other computer. After changing to
bridged mode:

1. obtain the VM's new local IPv4 address;
2. ping it from the other computer;
3. use that specific address for `--local`;
4. open UDP port 5000 inside the VM firewall.

Do not automatically use the VM's NAT or host-only address unless the other computer can
actually reach it.

---

## Troubleshooting

**It just hangs, then says `run timeout after 15000 ms`.** The two sides aren't reaching each
other. Check, in order:

1. **Tailscale is up on both** (Method A): `tailscale status` lists both devices, and
   `tailscale ping <peer>` gets replies. If that fails, fix Tailscale first.
2. **The mirror rule.** Server `--remote` must equal the client's `--local`, and vice versa. One
   wrong digit means silence, not an error.
3. **Right IPs.** Use the `100.x.x.x` values from `tailscale ip -4` (Method A), not the local LAN
   IPs.
4. **Server started first?** Start the server before the client.
5. **Firewall** (fallback): allow UDP 5000 / the `tailscale0` interface on both (Steps A5 / table).

**`ping` / `tailscale ping` works but the demo still fails.** Ping only proves the tunnel/routing.
It does **not** prove the addresses mirror correctly or the port is reachable. Trust the
`[RESULT]` line.

**"Address already in use" / bind error.** Something else uses that port, or a previous run
didn't exit. Close the old process, or pick another port — but change it **on both sides** so the
mirror still matches.

**See who is listening:** Linux `ss -lunp | grep 5000` · Windows `netstat -ano -p udp | findstr 5000`.

**Watch the packets (Linux, debugging):** `sudo tcpdump -n -i any 'udp port 5000'`.
Do **not** run `nc` on port 5000 while `rasta_node` is using it — it will steal the datagrams.

---

## Quick reference (per OS)

| Task | Windows | Linux |
| --- | --- | --- |
| Tailscale IP | `tailscale ip -4` | `tailscale ip -4` |
| Local (LAN) IP | `ipconfig` → IPv4 Address | `hostname -I` or `ip -4 addr` |
| Open UDP 5000 (fallback / LAN) | `New-NetFirewallRule -DisplayName "RaSTA UDP 5000" -Direction Inbound -Protocol UDP -LocalPort 5000 -Action Allow` | `sudo ufw allow 5000/udp` |
| Allow Tailscale iface | (usually automatic) | `sudo ufw allow in on tailscale0` |
| See listeners | `netstat -ano -p udp \| findstr 5000` | `ss -lunp \| grep 5000` |
| Built binary path | `.\target\release\rasta_node.exe` | `./target/release/rasta_node` |
| `rasta_node` run command | identical | identical |

---

## Command summary

```
# Step 0 — one machine, two terminals (sanity check)
SERVER:  cargo run -p rasta-node --release -- --role server --local 127.0.0.1:6000 --remote 127.0.0.1:5000
CLIENT:  cargo run -p rasta-node --release -- --role client --local 127.0.0.1:5000 --remote 127.0.0.1:6000

# Get each computer's Tailscale IP
tailscale ip -4

# Two computers over Tailscale (A = client, B = server)
SERVER (B, first):  cargo run -p rasta-node --release -- --role server --local B_IP:5000 --remote A_IP:5000
CLIENT (A, second): cargo run -p rasta-node --release -- --role client --local A_IP:5000 --remote B_IP:5000
```
