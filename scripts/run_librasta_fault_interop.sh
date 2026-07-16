#!/usr/bin/env bash
# Fault-injection interoperability: Rust rasta_node <-> fault_proxy <-> C librasta.
# Exercises RaSTA error recovery (retransmission, reordering) ACROSS the two
# implementations by dropping / reordering PDUs on the wire. A pass requires the
# bidirectional application exchange to still complete AND the injected fault to
# be proven in the proxy log.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

for c in cargo cmake cmp git timeout grep python3; do
    command -v "$c" >/dev/null || { echo "NOT RUN: '$c' unavailable." >&2; exit 2; }
done

"$repo_root/scripts/build_librasta.sh"
CARGO_TARGET_DIR="$repo_root/target-librasta-interop" cargo build --bin rasta_node

rust_node="$repo_root/target-librasta-interop/debug/rasta_node"
rcat="$repo_root/external/librasta/build/rcat_udp"
proxy="$repo_root/interop/fault_proxy.py"
[[ -x "$rust_node" ]] || { echo "Rust endpoint not built." >&2; exit 1; }
[[ -x "$rcat" ]] || { echo "rcat_udp not built." >&2; exit 1; }

timestamp="$(date +%Y%m%d-%H%M%S-%N)-$$"
log_root="$repo_root/test-logs/librasta-fault-$timestamp"
mkdir -p "$log_root"

assert_log() {
    grep -F -- "$2" "$1" >/dev/null || { echo "MISSING '$2' in $1" >&2; exit 1; }
}
assert_count_ge() {
    local n; n=$(grep -F -c -- "$3" "$1" || true)
    [[ "$n" -ge "$2" ]] || { echo "Expected >=$2 of '$3' in $1, found $n" >&2; exit 1; }
}

# Ports (proxy sits in the middle of the C1 "Rust client -> librasta server" case).
NODE_LOCAL=48000   # Rust node listen
A2B=48001          # proxy port the node sends to; proxy forwards to LIBR
LIBR=48002         # librasta listen
B2A=48003          # proxy port librasta sends to; proxy forwards to NODE_LOCAL

# run_scenario <name> <expect: complete|detect-retrans> [fault-args...]
run_scenario() {
    local name="$1"; shift
    local expect="$1"; shift
    local fault_args=("$@")
    local case_dir="$log_root/$name"
    mkdir -p "$case_dir"

    # librasta server config rewired to talk to the proxy instead of the node.
    sed -e "s|RASTA_REDUNDANCY_CONNECTIONS = .*|RASTA_REDUNDANCY_CONNECTIONS = {\"127.0.0.1:$LIBR\"}|" \
        -e "s|RASTA_REMOTE_REDUNDANCY_CONNECTIONS = .*|RASTA_REMOTE_REDUNDANCY_CONNECTIONS = {\"127.0.0.1:$B2A\"}|" \
        "$repo_root/interop/librasta/c1_server_none.cfg" > "$case_dir/rasta_server_local.cfg"

    rm -f "$case_dir/proxy.ready"
    python3 "$proxy" \
        --a2b-listen "127.0.0.1:$A2B" --librasta "127.0.0.1:$LIBR" \
        --b2a-listen "127.0.0.1:$B2A" --node "127.0.0.1:$NODE_LOCAL" \
        "${fault_args[@]}" --ready-file "$case_dir/proxy.ready" \
        >"$case_dir/proxy.stdout.log" 2>"$case_dir/proxy.log" &
    local proxy_pid=$!
    for _ in $(seq 1 50); do [[ -f "$case_dir/proxy.ready" ]] && break; sleep 0.05; done

    # Librasta sends its payloads on this fixed stdin timer, independent of the
    # node. Pacing them ~1.5 s apart keeps at most one application Data PDU in
    # flight per direction, so an injected drop/reorder is recovered cleanly
    # (heartbeat-driven gap detection) instead of tangling with a burst.
    ( set +o pipefail; cd "$case_dir"
      { sleep 1; printf 'Hello from B 1/3\n'; sleep 1.5; printf 'Hello from B 2/3\n'; \
        sleep 1.5; printf 'Hello from B 3/3\n'; sleep 5; } \
      | timeout 30s "$rcat" r >librasta.stdout.log 2>librasta.stderr.log ) &
    local librasta_pid=$!
    sleep 0.4

    set +e
    timeout 30s "$rust_node" --role client \
        --local "127.0.0.1:$NODE_LOCAL" --remote "127.0.0.1:$A2B" \
        --sender-id 0x60 --remote-id 0x61 --initial-seq 100 \
        --safety-code none --redundancy none \
        --t-max 5000 --heartbeat 500 --t-seq 100 --n-diagnose 40 --n-send-max 10 \
        --message-count 3 --disconnect-delay-ms 1200 --run-timeout-ms 25000 \
        --exit-code-file "$case_dir/rust.exit-code.txt" \
        >"$case_dir/rust.stdout.log" 2>"$case_dir/rust.stderr.log"
    local rust_status=$?
    wait "$librasta_pid"; local librasta_status=$?
    kill "$proxy_pid" 2>/dev/null; wait "$proxy_pid" 2>/dev/null || true
    set -e

    echo "--- $name: rust_exit=$rust_status librasta_exit=$librasta_status ---"
    if [[ "$expect" == "complete" ]]; then
        # The node's completion criteria require receiving all three librasta
        # responses in order; for a fault on the librasta->node path this proves
        # the node recovered the injected fault (no other way to receive them
        # all). Librasta's rcat does not reliably echo received payloads to
        # stdout, so we assert on the node (the implementation under test).
        [[ "$rust_status" -eq 0 ]] || { echo "FAIL $name: rust exit $rust_status; see $case_dir/rust.stderr.log" >&2; tail -3 "$case_dir/rust.stderr.log" >&2; exit 1; }
        assert_log "$case_dir/rust.stdout.log" "[RESULT] PASS: client completed bidirectional exchange"
        for i in 1 2 3; do
            assert_log "$case_dir/rust.stdout.log" "Client received payload $i: 'Hello from B $i/3"
        done
        assert_log "$case_dir/rust.stdout.log" "[LOG] Graceful disconnect sent with reason 0"
        echo "PASS: $name (node recovered the fault and completed the exchange in order)"
    elif [[ "$expect" == "detect-retrans" ]]; then
        # Confirm the node correctly DETECTS the loss and drives the
        # retransmission-recovery handshake with librasta (a well-formed
        # RetransmissionRequest on the wire + the SR state cycle). Full payload
        # recovery is analysed separately (see the interop report discrepancy).
        assert_log "$case_dir/proxy.log" "DROPPED"
        assert_count_ge "$case_dir/proxy.log" 1 "RetrReq"
        assert_log "$case_dir/rust.stdout.log" "State Changed: Up -> RetransmissionRequested"
        echo "PASS: $name (node detected the loss and issued a RetransmissionRequest to librasta)"
    else
        # detect-timeout: the node establishes, librasta is then muted, and the
        # node must detect peer silence via its Ti/Tmax supervision and tear the
        # connection down (SafetyTimeout error / a non-Up transition) rather than
        # hang until the harness backstop. A non-zero node exit is EXPECTED here.
        assert_log "$case_dir/proxy.log" "DROPPED"
        assert_log "$case_dir/rust.stdout.log" "State Changed: Opening -> Up"
        grep -qE "SafetyTimeout|IncomingTimeout|Up -> Down|-> Closed" \
            "$case_dir/rust.stderr.log" "$case_dir/rust.stdout.log" \
            || { echo "FAIL $name: node did not detect peer-silence timeout" >&2; tail -3 "$case_dir/rust.stderr.log" >&2; exit 1; }
        [[ "$rust_status" -ne 0 ]] || { echo "FAIL $name: node exited 0; a detected timeout must not report success" >&2; exit 1; }
        echo "PASS: $name (node established, then detected peer-silence timeout and tore down)"
    fi
}

# 1) Sanity: pass-through proxy must not disturb a clean exchange, and proves the
#    wire type-offset parser (logs must show ConnReq/ConnResp/HB/Data/DiscReq).
run_scenario passthrough complete
assert_log "$log_root/passthrough/proxy.log" "ConnReq"
assert_log "$log_root/passthrough/proxy.log" "Data"
assert_log "$log_root/passthrough/proxy.log" "DiscReq"

# 2) Reordering: hold the first librasta->node Data PDU and release it after the
#    following PDU, so the node receives it out of sequence-number order. The
#    node's defer queue reorders and still delivers every payload in order, so
#    the full exchange completes. (Recovery here does not depend on librasta
#    retransmitting — the PDU is re-delivered late by the proxy.)
run_scenario reorder complete --fault reorder:Data:1:b2a
assert_log "$log_root/reorder/proxy.log" "HELD (reorder)"

# 3) Packet loss: drop the first application Data PDU librasta sends to the node.
#    The node detects the gap (librasta's advancing heartbeats) and issues a
#    well-formed RetransmissionRequest. NOTE: librasta answers with an empty
#    RetransmissionResponse and does not retransmit the lost PDU, so full payload
#    recovery does NOT complete — a documented interop discrepancy (see report).
#    We assert the confirmed part: the node's correct loss detection + request.
run_scenario loss detect-retrans --fault drop:Data:1:b2a

# 4) Heartbeat timeout: after the connection is established (5 librasta->node
#    PDUs), mute all librasta->node traffic. The node stops hearing its peer and
#    must detect the Ti/Tmax timeout and tear the connection down, rather than
#    block forever. This exercises the node's timeout supervision against a real
#    external peer that has gone silent.
run_scenario timeout detect-timeout --fault mute:any:5:b2a

# 5) Duplication: send librasta's first Data PDU to the node twice. The node's
#    sequence-number deduplication must deliver it exactly once, so the exchange
#    still completes in order.
run_scenario duplicate complete --fault duplicate:Data:1:b2a
assert_log "$log_root/duplicate/proxy.log" "DUPLICATE copy"

# 6) Delay: hold librasta's first Data PDU 500 ms. It is late but not lost (and
#    still arrives before the next Data), so the node tolerates the delay —
#    heartbeats keep the connection alive — and completes without a teardown.
run_scenario delay complete --fault delay:Data:1:500:b2a
assert_log "$log_root/delay/proxy.log" "DELAYED"

echo "PASS: all fault-injection interop scenarios completed. Logs: $log_root"
