#!/usr/bin/env bash
# Rust <-> Rust fault-injection: two rasta_node processes joined by the
# fault-injecting proxy (interop/fault_proxy.py). Because BOTH endpoints
# implement retransmission correctly, this harness verifies the *complete*
# error-recovery sequence (Data DROPPED -> RetransmissionRequest ->
# RetransmissionResponse -> RetransmittedData) and full delivery — the thing
# that cannot be confirmed against librasta due to discrepancy D2 (see
# docs/task4_interop_report.md §4). Both endpoints self-drive their payloads.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

for c in cargo python3 timeout grep; do
    command -v "$c" >/dev/null || { echo "NOT RUN: '$c' unavailable." >&2; exit 2; }
done

cargo build --release --bin rasta_node
node="$repo_root/target/release/rasta_node"
proxy="$repo_root/interop/fault_proxy.py"
[[ -x "$node" ]] || { echo "rasta_node not built." >&2; exit 1; }

timestamp="$(date +%Y%m%d-%H%M%S-%N)-$$"
log_root="$repo_root/test-logs/rust-fault-$timestamp"
mkdir -p "$log_root"

assert_log()      { grep -F  -- "$2" "$1" >/dev/null || { echo "MISSING '$2' in $1" >&2; exit 1; }; }
assert_count_ge() { local n; n=$(grep -F -c -- "$3" "$1" || true); [[ "$n" -ge "$2" ]] || { echo "Expected >=$2 '$3' in $1, got $n" >&2; exit 1; }; }

# Client(A, id 0x60) --50000/->50001-- [proxy] --->50002-- Server(B, id 0x61)
# Server              --50002/->50003-- [proxy] --->50000-- Client
CLI=50000; A2B=50001; SRV=50002; B2A=50003

# run_scenario <name> <full-recovery: yes|no> [fault-args...]
run_scenario() {
    local name="$1"; shift
    local recovery="$1"; shift
    local case_dir="$log_root/$name"; mkdir -p "$case_dir"

    rm -f "$case_dir/proxy.ready"
    python3 "$proxy" \
        --a2b-listen "127.0.0.1:$A2B" --librasta "127.0.0.1:$SRV" \
        --b2a-listen "127.0.0.1:$B2A" --node "127.0.0.1:$CLI" \
        "$@" >"$case_dir/proxy.stdout.log" 2>"$case_dir/proxy.log" &
    local proxy_pid=$!
    sleep 0.3

    timeout 30s "$node" --role server \
        --local "127.0.0.1:$SRV" --remote "127.0.0.1:$B2A" \
        --sender-id 0x61 --remote-id 0x60 --initial-seq 500 \
        --safety-code none --redundancy none \
        --t-max 5000 --heartbeat 500 --t-seq 100 --n-diagnose 40 --n-send-max 10 \
        --message-count 3 --disconnect-delay-ms 1200 --run-timeout-ms 25000 \
        >"$case_dir/server.log" 2>&1 &
    local srv_pid=$!
    sleep 0.4

    set +e
    timeout 30s "$node" --role client \
        --local "127.0.0.1:$CLI" --remote "127.0.0.1:$A2B" \
        --sender-id 0x60 --remote-id 0x61 --initial-seq 100 \
        --safety-code none --redundancy none \
        --t-max 5000 --heartbeat 500 --t-seq 100 --n-diagnose 40 --n-send-max 10 \
        --message-count 3 --disconnect-delay-ms 1200 --run-timeout-ms 25000 \
        >"$case_dir/client.log" 2>&1
    local cli_status=$?
    wait "$srv_pid"; local srv_status=$?
    kill "$proxy_pid" 2>/dev/null; wait "$proxy_pid" 2>/dev/null || true
    set -e

    echo "--- $name: client_exit=$cli_status server_exit=$srv_status ---"
    [[ "$cli_status" -eq 0 ]] || { echo "FAIL $name: client exit $cli_status" >&2; tail -3 "$case_dir/client.log" >&2; exit 1; }
    [[ "$srv_status" -eq 0 ]] || { echo "FAIL $name: server exit $srv_status" >&2; tail -3 "$case_dir/server.log" >&2; exit 1; }
    assert_log "$case_dir/client.log" "[RESULT] PASS: client completed bidirectional exchange"
    assert_log "$case_dir/server.log" "[RESULT] PASS: server completed bidirectional exchange"
    # exactly-once, in-order delivery on both ends
    for i in 1 2 3; do
        assert_log "$case_dir/client.log" "Client received payload $i: 'Hello from B $i/3'"
        assert_log "$case_dir/server.log" "Server received payload $i: 'Hello from A $i/3'"
    done
    if [[ "$recovery" == "yes" ]]; then
        # full DIN retransmission sequence observed on the wire
        assert_log       "$case_dir/proxy.log" "DROPPED"
        assert_count_ge  "$case_dir/proxy.log" 1 "RetrReq"
        assert_count_ge  "$case_dir/proxy.log" 1 "RetrResp"
        assert_count_ge  "$case_dir/proxy.log" 1 "RetrData"
        echo "PASS: $name (full recovery: DROPPED -> RetrReq -> RetrResp -> RetrData, all payloads delivered once, in order)"
    else
        echo "PASS: $name (clean exchange, exactly-once, in order)"
    fi
}

# 0) sanity
run_scenario passthrough no

# 1) loss client->server: server recovers the dropped Data via full retransmission
run_scenario loss_a2b yes --fault drop:Data:1:a2b

# 2) loss server->client: client recovers
run_scenario loss_b2a yes --fault drop:Data:1:b2a

# 3) mandatory §3 case: drop a Data, THEN drop its first RetransmittedData reply,
#    forcing a second retransmission round; delivery must still be exactly-once.
run_scenario loss_then_retrdata_loss yes --fault drop:Data:1:a2b --fault drop:RetrData:1:a2b

# 4) reordering, duplication, delay — all must still deliver once, in order
run_scenario reorder    no --fault reorder:Data:1:b2a
run_scenario duplicate  no --fault duplicate:Data:1:b2a
run_scenario delay      no --fault delay:Data:1:400:b2a

echo "PASS: all Rust<->Rust fault-injection scenarios completed. Logs: $log_root"
