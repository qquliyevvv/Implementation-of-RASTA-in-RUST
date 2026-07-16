#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

for command_name in cargo cmake cmp git timeout grep; do
    command -v "$command_name" >/dev/null || {
        echo "NOT RUN: required Linux command '$command_name' is unavailable." >&2
        exit 2
    }
done

"$repo_root/scripts/build_librasta.sh"
CARGO_TARGET_DIR="$repo_root/target-librasta-interop" \
    cargo build --bin rasta_node

rust_node="$repo_root/target-librasta-interop/debug/rasta_node"
rcat="$repo_root/external/librasta/build/rcat_udp"
[[ -x "$rust_node" ]] || { echo "Rust Linux endpoint was not built." >&2; exit 1; }
[[ -x "$rcat" ]] || { echo "Pinned rcat_udp was not built." >&2; exit 1; }

timestamp="$(date +%Y%m%d-%H%M%S-%N)-$$"
log_root="$repo_root/test-logs/librasta-$timestamp"
mkdir "$log_root"

assert_log() {
    local path="$1"
    local expected="$2"
    grep -F -- "$expected" "$path" >/dev/null || {
        echo "Expected '$expected' was absent from $path" >&2
        exit 1
    }
}

assert_log_regex() {
    local path="$1"
    local pattern="$2"
    grep -E -- "$pattern" "$path" >/dev/null || {
        echo "Pattern '$pattern' was absent from $path" >&2
        exit 1
    }
}

assert_exact_file() {
    local path="$1"
    local expected="$2"
    [[ -f "$path" ]] && cmp -s "$path" <(printf '%s' "$expected") || {
        echo "$path did not contain exactly '$expected'" >&2
        exit 1
    }
}

check_status() {
    local name="$1"
    local status="$2"
    local stderr_path="$3"
    if [[ "$status" -ne 0 ]]; then
        echo "$name failed with exit code $status; see $stderr_path" >&2
        exit 1
    fi
}

run_c1() {
    local safety="$1"
    local client_port="$2"
    local server_port="$3"
    local config="$4"
    local case_dir="$log_root/c1-$safety"
    mkdir "$case_dir"
    cp "$repo_root/$config" "$case_dir/rasta_server_local.cfg"

    (
        set +o pipefail
        cd "$case_dir"
        {
            sleep 1
            printf 'Hello from B 1/3\n'
            sleep 0.4
            printf 'Hello from B 2/3\n'
            sleep 0.4
            printf 'Hello from B 3/3\n'
            sleep 4
        } | timeout 25s "$rcat" r >librasta.stdout.log 2>librasta.stderr.log
    ) &
    local librasta_pid=$!
    sleep 0.4

    set +e
    timeout 25s "$rust_node" \
        --role client \
        --local "127.0.0.1:$client_port" \
        --remote "127.0.0.1:$server_port" \
        --sender-id 0x60 \
        --remote-id 0x61 \
        --initial-seq 100 \
        --safety-code "$safety" \
        --md4-initial-value 0123456789abcdeffedcba9876543210 \
        --redundancy none \
        --t-max 5000 \
        --heartbeat 500 \
        --t-seq 100 \
        --n-diagnose 40 \
        --n-send-max 10 \
        --message-count 3 \
        --disconnect-delay-ms 1200 \
        --run-timeout-ms 20000 \
        --exit-code-file "$case_dir/rust.exit-code.txt" \
        >"$case_dir/rust.stdout.log" 2>"$case_dir/rust.stderr.log"
    local rust_status=$?
    wait "$librasta_pid"
    local librasta_status=$?
    set -e

    check_status "C1 Rust client ($safety)" "$rust_status" "$case_dir/rust.stderr.log"
    check_status "C1 Librasta server ($safety)" "$librasta_status" "$case_dir/librasta.stderr.log"
    assert_exact_file "$case_dir/rust.exit-code.txt" "0"
    assert_log "$case_dir/rust.stdout.log" "[RESULT] PASS: client completed bidirectional exchange"
    assert_log_regex "$case_dir/rust.stdout.log" '\[LOG\] Heartbeats observed: sent=[1-9][0-9]*, received=[1-9][0-9]*'
    for index in 1 2 3; do
        assert_log "$case_dir/rust.stdout.log" "Client sent payload $index: 'Hello from A $index/3'"
        # Librasta's rcat transmits the line's trailing newline as part of the
        # RaSTA payload, so the received text is "Hello from B N/3\n". Match the
        # payload content without the closing quote to tolerate that newline.
        assert_log "$case_dir/rust.stdout.log" "Client received payload $index: 'Hello from B $index/3"
        assert_log "$case_dir/librasta.stdout.log" "Hello from A $index/3"
    done
    assert_log "$case_dir/rust.stdout.log" "[LOG] Graceful disconnect sent with reason 0"
    assert_log "$case_dir/librasta.stdout.log" "received DiscReq"
    echo "PASS: C1 Rust client -> Librasta server ($safety)"
}

run_c2() {
    local safety="$1"
    local client_port="$2"
    local server_port="$3"
    local config="$4"
    local case_dir="$log_root/c2-$safety"
    mkdir "$case_dir"
    cp "$repo_root/$config" "$case_dir/rasta_client_local.cfg"

    timeout 25s "$rust_node" \
        --role server \
        --local "127.0.0.1:$server_port" \
        --remote "127.0.0.1:$client_port" \
        --sender-id 0x61 \
        --remote-id 0x60 \
        --initial-seq 500 \
        --safety-code "$safety" \
        --md4-initial-value 0123456789abcdeffedcba9876543210 \
        --redundancy none \
        --t-max 5000 \
        --heartbeat 500 \
        --t-seq 100 \
        --n-diagnose 40 \
        --n-send-max 10 \
        --message-count 3 \
        --disconnect-delay-ms 1200 \
        --run-timeout-ms 20000 \
        --exit-code-file "$case_dir/rust.exit-code.txt" \
        >"$case_dir/rust.stdout.log" 2>"$case_dir/rust.stderr.log" &
    local rust_pid=$!
    sleep 0.4

    set +e
    (
        set +o pipefail
        cd "$case_dir"
        {
            sleep 1
            printf 'Hello from A 1/3\n'
            sleep 0.4
            printf 'Hello from A 2/3\n'
            sleep 0.4
            printf 'Hello from A 3/3\n'
            sleep 3
        } | timeout 25s "$rcat" s >librasta.stdout.log 2>librasta.stderr.log
    )
    local librasta_status=$?
    wait "$rust_pid"
    local rust_status=$?
    set -e

    check_status "C2 Librasta client ($safety)" "$librasta_status" "$case_dir/librasta.stderr.log"
    check_status "C2 Rust server ($safety)" "$rust_status" "$case_dir/rust.stderr.log"
    assert_exact_file "$case_dir/rust.exit-code.txt" "0"
    assert_log "$case_dir/rust.stdout.log" "[RESULT] PASS: server completed bidirectional exchange"
    assert_log_regex "$case_dir/rust.stdout.log" '\[LOG\] Heartbeats observed: sent=[1-9][0-9]*, received=[1-9][0-9]*'
    for index in 1 2 3; do
        # Librasta's rcat transmits the line's trailing newline as part of the
        # RaSTA payload, so the received text is "Hello from A N/3\n". Match the
        # payload content without the closing quote to tolerate that newline.
        assert_log "$case_dir/rust.stdout.log" "Server received payload $index: 'Hello from A $index/3"
        assert_log "$case_dir/rust.stdout.log" "Server sent payload $index: 'Hello from B $index/3'"
        assert_log "$case_dir/librasta.stdout.log" "Hello from B $index/3"
    done
    assert_log "$case_dir/rust.stdout.log" "[LOG] Graceful disconnect received with reason 0"
    echo "PASS: C2 Librasta client -> Rust server ($safety)"
}

run_c1 none 47000 47001 interop/librasta/c1_server_none.cfg
run_c1 md4low8 47010 47011 interop/librasta/c1_server_md4.cfg
run_c2 none 47020 47021 interop/librasta/c2_client_none.cfg
run_c2 md4low8 47030 47031 interop/librasta/c2_client_md4.cfg

echo "PASS: executable Rust/Librasta base interop cases completed. Logs: $log_root"
