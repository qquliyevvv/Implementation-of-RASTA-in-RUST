# Rust / Librasta interoperability configuration matrix

This matrix describes the exact inputs used by `scripts/run_librasta_interop.sh`. It is a configuration contract, not evidence that the external test ran.

| Parameter | Rust endpoint | Librasta | Test value |
| --- | --- | --- | --- |
| Protocol version | Strictly sends and accepts only `0303` | `RASTA_ACCEPTED_VERSIONS` | `0303` |
| Role | Explicit `--role`; lower ID must be client | `rcat_udp s` is client, `r` is server | client `0x60`, server `0x61` |
| Network ID | Redundancy reserved field is zero; no configurable network ID | `RASTA_NETWORK` is connection metadata | `1234` in C config; not compared on Rust wire path |
| Redundancy channels | CLI has one UDP transport plus an explicit disabled transport | Configurable list | One real UDP channel |
| Redundancy check code | `--redundancy none` | `RASTA_CRC_TYPE = TYPE_A` (width 0) | No RL check bytes |
| SR safety code diagnostic | `--safety-code none` | `RASTA_SR_CHECKSUM_LEN = NONE` | 0 bytes |
| Required SR safety code case | `--safety-code md4low8` | `RASTA_SR_CHECKSUM_LEN = HALF`, algorithm MD4 | Lower 8 bytes |
| MD4 initial value | `0123456789abcdeffedcba9876543210` byte string | A=`67452301`, B=`efcdab89`, C=`98badcfe`, D=`10325476` | Standard MD4 IV |
| `T_MAX` | `--t-max 5000` | `RASTA_T_MAX = 5000` | 5000 ms |
| `T_H` | `--heartbeat 500` | `RASTA_T_H = 500` | 500 ms |
| `T_SEQ` | `--t-seq 100` | `RASTA_T_SEQ = 100` | 100 ms |
| `N_DIAGNOSE` | `--n-diagnose 200` | `RASTA_N_DIAGNOSE = 200` | 200 ms |
| Advertised send/receive window | `--n-send-max 10`, locally clamped to 16 | `RASTA_SEND_MAX = 10`, `RASTA_MWA = 10` | 10 |
| Application receive queue | Fixed 8 messages | `RASTA_RECVQUEUE_SIZE = 8` | 8 |
| Retransmission storage | Fixed 16 Data/RetrData entries, no overwrite | `RASTA_RETRANSMISSION_QUEUE_SIZE = 16` | 16 |
| Deferred storage | Fixed 4 PDUs | `RASTA_N_DEFERQUEUE_SIZE = 4` | 4 |
| Packetization | Parser supports valid repeated length-prefixed messages; CLI sends one message/PDU | `RASTA_MAX_PACKET = 1` | 1 |
| Rust application payload limit | One CLI message plus its 2-byte length must fit the 256-byte PDU payload | rcat input bounded by 500 bytes | Visible test string is 16 bytes; Rust length-prefixed entry is 18 bytes. The scripted rcat line includes LF before Rust trims it. |
| Initial sequence | Configurable | Configurable | client 100, server 500 |

## Port matrix

| Case | Direction | Safety code | Rust address | Librasta address | Config |
| --- | --- | --- | --- | --- | --- |
| C1-NONE | Rust client → Librasta server | none | `127.0.0.1:47000` | `127.0.0.1:47001` | `librasta/c1_server_none.cfg` |
| C1-MD4 | Rust client → Librasta server | MD4 lower 8 | `127.0.0.1:47010` | `127.0.0.1:47011` | `librasta/c1_server_md4.cfg` |
| C2-NONE | Librasta client → Rust server | none | `127.0.0.1:47021` | `127.0.0.1:47020` | `librasta/c2_client_none.cfg` |
| C2-MD4 | Librasta client → Rust server | MD4 lower 8 | `127.0.0.1:47031` | `127.0.0.1:47030` | `librasta/c2_client_md4.cfg` |

Rust's DIN CRC B/C/D/E variants pass known vectors and byte-exact Rust wire fixtures, but have not been executed against Librasta. The prepared interop cases deliberately use the zero-width `none`/`TYPE_A` pair.
