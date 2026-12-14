#!/bin/bash
# Multi-protocol performance test runner for Ferrum Edge
# Usage: ./run_protocol_test.sh <protocol> [options]
#   Protocols: http1, http1-tls, http2, http3, ws, grpc, tcp, tcp-tls, udp, udp-dtls, all
#   Options:
#     --duration <secs>    Test duration (default: 30)
#     --concurrency <n>    Concurrent connections (default: 100)
#     --payload-size <n>   Payload bytes for echo tests (default: 10240; UDP legs cap at 2048)
#     --json               Output JSON results
#     --skip-build         Skip build entirely (use existing binaries)
#     --envoy              Compare Ferrum Edge against Envoy (requires envoy in PATH)
#   Environment (standard mode):
#     BENCH_ORDER=gateway-first|direct-first  Leg order per protocol (default gateway-first).
#                          Alternate it across repeated runs so thermal drift does
#                          not always penalise the same leg.
#     BENCH_COOLDOWN=<secs>  Idle pause before each measured leg (default 0).
#     BENCH_CPU_OUT=<file>   Append one JSON line per gateway leg with the gateway
#                          process CPU seconds consumed during that leg.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$(dirname "$SCRIPT_DIR")")")"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m'

# Defaults
PROTOCOL="${1:-all}"
shift 2>/dev/null || true
DURATION=30
CONCURRENCY=100
PAYLOAD_SIZE=10240
JSON_FLAG=""
SKIP_BUILD=false
ENVOY_MODE=false

# Parse options
while [[ $# -gt 0 ]]; do
    case $1 in
        --duration) DURATION="$2"; shift 2 ;;
        --concurrency) CONCURRENCY="$2"; shift 2 ;;
        --payload-size) PAYLOAD_SIZE="$2"; shift 2 ;;
        --json) JSON_FLAG="--json"; shift ;;
        --skip-build) SKIP_BUILD=true; shift ;;
        --envoy) ENVOY_MODE=true; shift ;;
        *) shift ;;
    esac
done

# Ports
GATEWAY_HTTP_PORT=8000
GATEWAY_HTTPS_PORT=8443
ENVOY_ADMIN_PORT=15000
# Every fixed port the backend, gateway, and Envoy bind. The startup conflict
# check and cleanup share this one list so they can never drift apart.
BENCH_PORTS="3001 3002 3003 3004 3005 3006 3010 3443 3444 3445 3446 3447 50052 50053 \
$GATEWAY_HTTP_PORT $GATEWAY_HTTPS_PORT 5001 5003 5004 5010 $ENVOY_ADMIN_PORT"

# Track PIDs and artifacts created by this run. Cleanup terminates only these
# PIDs (never anything an unrelated local service or a prior run started) and
# deletes certs/results only once this run actually produced them.
BACKEND_PID=""
GATEWAY_PID=""
ENVOY_PID=""
RESULTS_DIR=""
ARTIFACTS_OWNED=false
# Set when the Envoy comparison report fails so cleanup keeps its raw results.
KEEP_RESULTS=false

# Gracefully stop a PID this run started: TERM, bounded wait, then KILL.
stop_pid() {
    local pid="$1"
    local attempt
    [ -z "$pid" ] && return 0
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        for attempt in 1 2 3 4 5; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 1
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
        wait "$pid" 2>/dev/null || true
    fi
}

# Refuse a port that is already bound instead of killing its owner.
check_port_available() {
    local port="$1"
    if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
        echo -e "${RED}Required TCP port $port is already in use. Inspect it with: lsof -nP -iTCP:$port -sTCP:LISTEN${NC}"
        return 1
    fi
    if lsof -nP -iUDP:"$port" >/dev/null 2>&1; then
        echo -e "${RED}Required UDP port $port is already in use. Inspect it with: lsof -nP -iUDP:$port${NC}"
        return 1
    fi
}

check_ports_available() {
    if ! command -v lsof >/dev/null 2>&1; then
        echo -e "${RED}lsof is required to detect port conflicts before starting.${NC}"
        return 1
    fi
    local port
    for port in $BENCH_PORTS; do
        check_port_available "$port" || return 1
    done
}

cleanup() {
    echo -e "\n${YELLOW}Cleaning up...${NC}"
    stop_pid "$GATEWAY_PID"
    stop_pid "$BACKEND_PID"
    stop_pid "$ENVOY_PID"
    if $ARTIFACTS_OWNED; then
        rm -rf "$SCRIPT_DIR/certs" 2>/dev/null || true
        rm -f "$SCRIPT_DIR"/ferrum_runtime_*.yaml 2>/dev/null || true
        if [ -n "$RESULTS_DIR" ] && ! $KEEP_RESULTS; then
            rm -rf "$RESULTS_DIR" 2>/dev/null || true
        fi
    fi
    echo -e "${GREEN}Cleanup complete${NC}"
}
trap cleanup EXIT

# Check if a binary is up-to-date (newer than all Rust source files in its crate)
binary_is_fresh() {
    local binary="$1"
    local src_dir="$2"
    [ -f "$binary" ] || return 1
    # If any Rust, TOML (manifests, .cargo/config.toml), lock, or .proto file
    # is newer than the binary, it's stale
    local newer
    newer=$(find "$src_dir" \( -name '*.rs' -o -name '*.toml' -o -name 'Cargo.lock' -o -name '*.proto' \) -newer "$binary" -print -quit 2>/dev/null)
    [ -z "$newer" ]
}

# Top-level crate inputs (manifests, build script, root-level bin sources).
manifest_is_fresh() {
    local binary="$1"
    local crate_dir="$2"
    [ -f "$binary" ] || return 1
    local newer
    newer=$(find "$crate_dir" -maxdepth 1 \( -name '*.rs' -o -name 'Cargo.toml' -o -name 'Cargo.lock' \) -newer "$binary" -print -quit 2>/dev/null)
    [ -z "$newer" ]
}

# Build
build() {
    if $SKIP_BUILD; then
        echo -e "${YELLOW}Skipping build (--skip-build)${NC}"
        return
    fi

    local gateway_bin="$PROJECT_ROOT/target/release/ferrum-edge"
    local bench_bin="$SCRIPT_DIR/target/release/proto_bench"

    local need_gateway=true
    local need_bench=true

    # The gateway build reads src/, the root manifests, build.rs, proto/, the
    # patched crates in vendor/, and .cargo/config.toml; the bench crate keeps
    # proto_bench.rs/proto_backend.rs at its root.
    if binary_is_fresh "$gateway_bin" "$PROJECT_ROOT/src" \
        && binary_is_fresh "$gateway_bin" "$PROJECT_ROOT/proto" \
        && binary_is_fresh "$gateway_bin" "$PROJECT_ROOT/vendor" \
        && binary_is_fresh "$gateway_bin" "$PROJECT_ROOT/.cargo" \
        && manifest_is_fresh "$gateway_bin" "$PROJECT_ROOT"; then
        need_gateway=false
    fi
    if binary_is_fresh "$bench_bin" "$SCRIPT_DIR/src" \
        && binary_is_fresh "$bench_bin" "$SCRIPT_DIR/proto" \
        && manifest_is_fresh "$bench_bin" "$SCRIPT_DIR"; then
        need_bench=false
    fi

    if ! $need_gateway && ! $need_bench; then
        echo -e "${GREEN}Binaries up-to-date, skipping build${NC}"
        return
    fi

    echo -e "${BLUE}Building multi-protocol test suite...${NC}"
    if $need_gateway; then
        cd "$PROJECT_ROOT"
        cargo build --release --bin ferrum-edge 2>&1 | tail -1
    else
        echo -e "  ${GREEN}ferrum-edge binary is fresh${NC}"
    fi
    if $need_bench; then
        cd "$SCRIPT_DIR"
        cargo build --release 2>&1 | tail -1
    else
        echo -e "  ${GREEN}proto_bench/proto_backend binaries are fresh${NC}"
    fi
    echo -e "${GREEN}Build complete${NC}"
}

# Start multi-protocol backend
start_backend() {
    echo -e "${YELLOW}Starting multi-protocol backend...${NC}"
    cd "$SCRIPT_DIR"
    ./target/release/proto_backend > "$SCRIPT_DIR/backend.log" 2>&1 &
    BACKEND_PID=$!

    # Wait for backend health (check HTTP/1.1 health port)
    for i in $(seq 1 10); do
        if curl -sf http://127.0.0.1:3010/health > /dev/null 2>&1; then
            echo -e "${GREEN}Backend started (PID: $BACKEND_PID)${NC}"
            return
        fi
        sleep 1
    done
    echo -e "${RED}Backend failed to start${NC}"
    cat "$SCRIPT_DIR/backend.log" | tail -20
    exit 1
}

# Substitute CA_PATH in Ferrum YAML configs (same placeholder pattern as Envoy).
prepare_ferrum_config() {
    local src_config="$1"
    local ca_path="$2"
    local runtime_config="$SCRIPT_DIR/ferrum_runtime_$(basename "$src_config")"

    sed -e "s|CA_PATH|${ca_path}|g" \
        "$src_config" > "$runtime_config"

    echo "$runtime_config"
}

# Start gateway with config
start_gateway() {
    local config_file="$1"
    local extra_env="$2"
    echo -e "${YELLOW}Starting gateway [$(basename "$config_file")]...${NC}"

    # Wait for certs from backend
    local cert_dir="$SCRIPT_DIR/certs"
    for i in $(seq 1 5); do
        [ -f "$cert_dir/ca.pem" ] && [ -f "$cert_dir/cert.pem" ] && break
        sleep 1
    done

    local runtime_config
    runtime_config=$(prepare_ferrum_config "$config_file" "$cert_dir/ca.pem")

    cd "$PROJECT_ROOT"
    local env_cmd=(
        env
        FERRUM_MODE=file
        "FERRUM_FILE_CONFIG_PATH=$runtime_config"
        "FERRUM_PROXY_HTTP_PORT=$GATEWAY_HTTP_PORT"
        "FERRUM_PROXY_HTTPS_PORT=$GATEWAY_HTTPS_PORT"
        # Minimize non-proxy overhead
        FERRUM_LOG_LEVEL=error
        FERRUM_ADD_VIA_HEADER=false
        FERRUM_ADD_FORWARDED_HEADER=false
        # Disable per-request validation checks (no plugins = safe to skip)
        FERRUM_MAX_REQUEST_BODY_SIZE_BYTES=0
        FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES=0
        FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES=0
        FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS=0
        FERRUM_MAX_CONNECTIONS=0
        FERRUM_MAX_HEADER_COUNT=0
        FERRUM_MAX_URL_LENGTH_BYTES=0
        FERRUM_MAX_QUERY_PARAMS=0
        # Connection pool tuning
        FERRUM_POOL_MAX_IDLE_PER_HOST=200
        FERRUM_POOL_IDLE_TIMEOUT_SECONDS=120
        FERRUM_POOL_ENABLE_HTTP_KEEP_ALIVE=true
        FERRUM_POOL_CLEANUP_INTERVAL_SECONDS=30
        FERRUM_POOL_WARMUP_ENABLED=true
        FERRUM_TLS_NO_VERIFY=true
        # HTTP/2 flow control tuning (8 MiB stream, 32 MiB connection, adaptive BDP)
        FERRUM_POOL_HTTP2_INITIAL_STREAM_WINDOW_SIZE=8388608
        FERRUM_POOL_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE=33554432
        FERRUM_POOL_HTTP2_ADAPTIVE_WINDOW=true
        FERRUM_POOL_HTTP2_MAX_FRAME_SIZE=1048576
        FERRUM_POOL_HTTP2_MAX_CONCURRENT_STREAMS=1000
        FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST=16
        # Frontend HTTP/2 flow control — use large trusted-client windows for benchmarking
        FERRUM_FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE=8388608
        FERRUM_FRONTEND_H2_INITIAL_CONNECTION_WINDOW_SIZE=33554432
        FERRUM_FRONTEND_H2_MAX_FRAME_SIZE=1048576
        # Server-side HTTP/2 tuning
        FERRUM_SERVER_HTTP2_MAX_CONCURRENT_STREAMS=1000
        # HTTP/3 QUIC transport tuning (8 MiB stream, 32 MiB connection, 8 MiB send)
        FERRUM_HTTP3_MAX_STREAMS=1000
        FERRUM_HTTP3_STREAM_RECEIVE_WINDOW=8388608
        FERRUM_HTTP3_RECEIVE_WINDOW=33554432
        FERRUM_HTTP3_SEND_WINDOW=8388608
        FERRUM_HTTP3_POOL_IDLE_TIMEOUT_SECONDS=120
        # UDP tuning
        FERRUM_UDP_MAX_SESSIONS=10000
        FERRUM_UDP_CLEANUP_INTERVAL_SECONDS=10
        FERRUM_UDP_RECVMMSG_BATCH_SIZE=64
        # WebSocket tunnel mode for raw TCP copy when no frame plugins
        FERRUM_WEBSOCKET_TUNNEL_MODE=true
    )
    if [ -f "$cert_dir/cert.pem" ]; then
        env_cmd+=(
            "FERRUM_FRONTEND_TLS_CERT_PATH=$cert_dir/cert.pem"
            "FERRUM_FRONTEND_TLS_KEY_PATH=$cert_dir/key.pem"
            "FERRUM_DTLS_CERT_PATH=$cert_dir/cert.pem"
            "FERRUM_DTLS_KEY_PATH=$cert_dir/key.pem"
        )
    fi
    # Append extra env vars (space separated KEY=VALUE pairs)
    if [ -n "$extra_env" ]; then
        for kv in $extra_env; do
            env_cmd+=("$kv")
        done
    fi
    # Optional caller-supplied env var injection for one-off tuning experiments.
    if [ -n "${FERRUM_EXTRA_ENV:-}" ]; then
        for kv in $FERRUM_EXTRA_ENV; do
            env_cmd+=("$kv")
        done
    fi

    "${env_cmd[@]}" ./target/release/ferrum-edge run > "$SCRIPT_DIR/gateway.log" 2>&1 &
    GATEWAY_PID=$!

    for i in $(seq 1 10); do
        if curl -sf "http://127.0.0.1:$GATEWAY_HTTP_PORT/health" > /dev/null 2>&1; then
            echo -e "${GREEN}Gateway started (PID: $GATEWAY_PID)${NC}"
            return
        fi
        sleep 1
    done
    echo -e "${RED}Gateway failed to start${NC}"
    tail -20 "$SCRIPT_DIR/gateway.log"
    exit 1
}

stop_gateway() {
    stop_pid "$GATEWAY_PID"
    GATEWAY_PID=""
    sleep 1
}

# ── Envoy lifecycle ──────────────────────────────────────────────────────────

check_envoy() {
    if ! command -v envoy &> /dev/null; then
        echo -e "${RED}Error: envoy not found in PATH${NC}"
        echo -e "Install Envoy:"
        echo -e "  macOS:  brew install envoy"
        echo -e "  Linux:  see https://www.envoyproxy.io/docs/envoy/latest/start/install"
        exit 1
    fi
    local version
    version=$(envoy --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    echo -e "${GREEN}Found Envoy: v${version}${NC}"
}

# Prepare envoy config with real cert paths (sed CERT_PATH/KEY_PATH placeholders)
prepare_envoy_config() {
    local src_config="$1"
    local cert_dir="$SCRIPT_DIR/certs"
    local runtime_config="$RESULTS_DIR/envoy_runtime_$(basename "$src_config")"

    sed -e "s|CERT_PATH|${cert_dir}/cert.pem|g" \
        -e "s|KEY_PATH|${cert_dir}/key.pem|g" \
        -e "s|CA_PATH|${cert_dir}/ca.pem|g" \
        "$src_config" > "$runtime_config"

    echo "$runtime_config"
}

start_envoy() {
    local config_file="$1"
    echo -e "  ${YELLOW}Starting Envoy [$(basename "$config_file")]...${NC}"

    # Prepare config with real cert paths
    local runtime_config
    runtime_config=$(prepare_envoy_config "$config_file")

    # Use all available CPU cores (matches ferrum-edge tokio default)
    local num_cpus
    num_cpus=$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)

    cd "$SCRIPT_DIR"
    envoy -c "$runtime_config" --concurrency "$num_cpus" -l error --disable-hot-restart \
        > "$SCRIPT_DIR/envoy.log" 2>&1 &
    ENVOY_PID=$!

    # Wait for Envoy admin to be ready
    for i in $(seq 1 15); do
        if curl -sf "http://127.0.0.1:$ENVOY_ADMIN_PORT/ready" > /dev/null 2>&1; then
            echo -e "  ${GREEN}Envoy started (PID: $ENVOY_PID)${NC}"
            return
        fi
        sleep 1
    done
    echo -e "  ${RED}Envoy failed to start${NC}"
    tail -30 "$SCRIPT_DIR/envoy.log"
    exit 1
}

stop_envoy() {
    stop_pid "$ENVOY_PID"
    ENVOY_PID=""
    sleep 1
}

# Cumulative user+system CPU seconds of a PID (all threads), or empty. `ps`
# runs from the shell so the Python helpers never spawn a process.
proc_cpu_seconds() {
    local pid="$1"
    if [ -r "/proc/$pid/stat" ]; then
        python3 -c 'import os, sys
fields = open(sys.argv[1]).read().rsplit(")", 1)[1].split()
print((int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"))' "/proc/$pid/stat" 2>/dev/null
    else
        # macOS: cputime is [[DD-]HH:]MM:SS.ss with 10 ms resolution.
        ps -o cputime= -p "$pid" 2>/dev/null | python3 -c 'import sys
raw = sys.stdin.read().strip()
if raw:
    days, _, clock = raw.rpartition("-")
    seconds = 0.0
    for part in clock.split(":"):
        seconds = seconds * 60 + float(part)
    print(seconds + int(days or 0) * 86400)' 2>/dev/null
    fi
}

BENCH_ORDER="${BENCH_ORDER:-gateway-first}"
BENCH_COOLDOWN="${BENCH_COOLDOWN:-0}"
BENCH_CPU_OUT="${BENCH_CPU_OUT:-}"

# Measure one leg through the gateway, recording gateway CPU when requested.
run_gateway_leg() {
    local key="$1" label="$2" proto="$3" target="$4"
    shift 4
    if [ "$BENCH_COOLDOWN" != "0" ]; then sleep "$BENCH_COOLDOWN"; fi
    local cpu_before wall_before
    cpu_before=$(proc_cpu_seconds "$GATEWAY_PID")
    wall_before=$(python3 -c 'import time; print(time.monotonic())')
    run_bench "$label" "$proto" "$target" "$@"
    if [ -n "$BENCH_CPU_OUT" ] && [ -n "$cpu_before" ]; then
        local cpu_after wall_after
        cpu_after=$(proc_cpu_seconds "$GATEWAY_PID")
        wall_after=$(python3 -c 'import time; print(time.monotonic())')
        python3 -c 'import json, sys; k, b, a, wb, wa = sys.argv[1:]; print(json.dumps({"protocol_key": k, "gateway_cpu_seconds": round(float(a) - float(b), 4), "wall_seconds": round(float(wa) - float(wb), 4)}))' \
            "$key" "$cpu_before" "$cpu_after" "$wall_before" "$wall_after" >> "$BENCH_CPU_OUT"
    fi
}

run_direct_leg() {
    local label="$1" proto="$2" target="$3"
    shift 3
    if [ "$BENCH_COOLDOWN" != "0" ]; then sleep "$BENCH_COOLDOWN"; fi
    run_bench "$label" "$proto" "$target" "$@"
}

# run_pair <key> <name> <proto> <gateway target> <direct target> [direct label suffix] -- [extra args]
run_pair() {
    local key="$1" name="$2" proto="$3" gateway_target="$4" direct_target="$5"
    shift 5
    if [ "$BENCH_ORDER" = "direct-first" ]; then
        run_direct_leg "$name (direct backend)" "$proto" "$direct_target" "$@"
        run_gateway_leg "$key" "$name (via gateway)" "$proto" "$gateway_target" "$@"
    else
        run_gateway_leg "$key" "$name (via gateway)" "$proto" "$gateway_target" "$@"
        run_direct_leg "$name (direct backend)" "$proto" "$direct_target" "$@"
    fi
}

# UDP datagrams stay below the loopback MTU: cap larger requested payloads.
udp_payload() {
    if [ "$PAYLOAD_SIZE" -gt 2048 ]; then echo 2048; else echo "$PAYLOAD_SIZE"; fi
}

# Run bench
run_bench() {
    local label="$1"
    local proto="$2"
    local target="$3"
    shift 3
    local extra_args="$@"

    echo -e "\n${CYAN}════════════════════════════════════════${NC}"
    echo -e "${CYAN}  $label${NC}"
    echo -e "${CYAN}  Target: $target${NC}"
    echo -e "${CYAN}  Duration: ${DURATION}s  Concurrency: $CONCURRENCY  Payload: ${PAYLOAD_SIZE}B${NC}"
    echo -e "${CYAN}════════════════════════════════════════${NC}\n"

    "$SCRIPT_DIR/target/release/proto_bench" "$proto" \
        --target "$target" \
        --duration "$DURATION" \
        --concurrency "$CONCURRENCY" \
        --payload-size "$PAYLOAD_SIZE" \
        $extra_args $JSON_FLAG

    echo ""
}

# Run bench and capture JSON result to a file (used in --envoy mode)
run_bench_capture() {
    local result_file="$1"
    local label="$2"
    local proto="$3"
    local target="$4"
    shift 4
    local extra_args="$@"

    echo -e "    ${CYAN}$label (${DURATION}s, ${CONCURRENCY}c)${NC}"

    "$SCRIPT_DIR/target/release/proto_bench" "$proto" \
        --target "$target" \
        --duration "$DURATION" \
        --concurrency "$CONCURRENCY" \
        --payload-size "$PAYLOAD_SIZE" \
        $extra_args --json > "$RESULTS_DIR/$result_file" 2>/dev/null

    # Show a quick summary inline
    local rps errors
    rps=$(python3 -c 'import json, sys; d=json.load(open(sys.argv[1])); print(format(d["rps"], ",.0f"))' "$RESULTS_DIR/$result_file" 2>/dev/null || echo "?")
    errors=$(python3 -c 'import json, sys; d=json.load(open(sys.argv[1])); print(d["total_errors"])' "$RESULTS_DIR/$result_file" 2>/dev/null || echo "?")
    echo -e "      RPS: ${GREEN}${rps}${NC}  Errors: ${errors}"
}

# ── Protocol test functions (standard mode) ──────────────────────────────────

test_http1() {
    start_gateway "$SCRIPT_DIR/configs/http1_perf.yaml"
    sleep 1
    run_pair http1 "HTTP/1.1" http1 "http://127.0.0.1:$GATEWAY_HTTP_PORT/echo" "http://127.0.0.1:3001/echo"
}

test_http1_tls() {
    start_gateway "$SCRIPT_DIR/configs/http1_tls_perf.yaml"
    sleep 1
    # Same client protocol on both legs: the direct baseline is HTTPS/1.1 to the
    # backend's TLS listener, so the overhead is the gateway hop, not TLS itself.
    run_pair http1-tls "HTTP/1.1+TLS" http1 "https://127.0.0.1:$GATEWAY_HTTPS_PORT/echo" "https://127.0.0.1:3447/echo"
}

test_http2() {
    start_gateway "$SCRIPT_DIR/configs/http2_perf.yaml" "FERRUM_POOL_ENABLE_HTTP2=true"
    sleep 1
    run_pair http2 "HTTP/2" http2 "https://127.0.0.1:$GATEWAY_HTTPS_PORT/echo" "https://127.0.0.1:3443/echo"
}

test_http3() {
    start_gateway "$SCRIPT_DIR/configs/http3_perf.yaml" "FERRUM_ENABLE_HTTP3=true"
    sleep 1
    run_pair http3 "HTTP/3" http3 "https://127.0.0.1:$GATEWAY_HTTPS_PORT/echo" "https://127.0.0.1:3445/echo"
}

test_ws() {
    start_gateway "$SCRIPT_DIR/configs/ws_perf.yaml"
    sleep 1
    run_pair ws "WebSocket" ws "ws://127.0.0.1:$GATEWAY_HTTP_PORT/ws" "ws://127.0.0.1:3003"
}

test_grpc() {
    start_gateway "$SCRIPT_DIR/configs/grpc_perf.yaml"
    sleep 1
    run_pair grpc "gRPC" grpc "http://127.0.0.1:$GATEWAY_HTTP_PORT" "http://127.0.0.1:50052"
}

test_tcp() {
    start_gateway "$SCRIPT_DIR/configs/tcp_perf.yaml"
    sleep 1
    run_pair tcp "TCP" tcp "127.0.0.1:5010" "127.0.0.1:3004"
}

test_tcp_tls() {
    start_gateway "$SCRIPT_DIR/configs/tcp_tls_perf.yaml"
    sleep 1
    run_pair tcp-tls "TCP+TLS" tcp "127.0.0.1:5001" "127.0.0.1:3444" --tls
}

test_udp() {
    start_gateway "$SCRIPT_DIR/configs/udp_perf.yaml"
    sleep 1
    local SAVED_PAYLOAD=$PAYLOAD_SIZE
    PAYLOAD_SIZE=$(udp_payload)
    run_pair udp "UDP" udp "127.0.0.1:5003" "127.0.0.1:3005"
    PAYLOAD_SIZE=$SAVED_PAYLOAD
}

test_udp_dtls() {
    start_gateway "$SCRIPT_DIR/configs/udp_dtls_perf.yaml"
    sleep 1
    local SAVED_PAYLOAD=$PAYLOAD_SIZE
    PAYLOAD_SIZE=$(udp_payload)
    run_pair udp-dtls "UDP+DTLS" udp "127.0.0.1:5004" "127.0.0.1:3006" --tls
    PAYLOAD_SIZE=$SAVED_PAYLOAD
}

# ── Envoy comparison mode ────────────────────────────────────────────────────

# Protocols supported by both Ferrum Edge and Envoy
ENVOY_SUPPORTED="http1 http1-tls ws grpc tcp tcp-tls udp"
# Protocols only Ferrum Edge supports or where the bench client is incompatible
# http2: hyper's raw h2 client gets ConnectionReset from Envoy (known h2c compat issue);
#         gRPC already covers HTTP/2 semantics via tonic which works fine with Envoy
ENVOY_UNSUPPORTED="http2 http3 udp-dtls"

envoy_compare_protocol() {
    local p="$1"
    local bench_proto bench_target direct_target bench_extra=""
    local ferrum_config ferrum_extra="" envoy_config

    case "$p" in
        http1)
            bench_proto=http1
            bench_target="http://127.0.0.1:$GATEWAY_HTTP_PORT/echo"
            direct_target="http://127.0.0.1:3001/echo"
            ferrum_config="$SCRIPT_DIR/configs/http1_perf.yaml"
            envoy_config="$SCRIPT_DIR/configs/envoy/http1.yaml"
            ;;
        http1-tls)
            # End-to-end TLS topology: both gateways terminate downstream TLS
            # and originate TLS to the backend on 3447, and the direct
            # baseline hits that same TLS backend port. The frontend-only
            # http1_tls_perf.yaml belongs to the Ferrum-only test_http1_tls
            # path; pairing it here would give Ferrum plain-HTTP upstream
            # work beside Envoy's TLS origination.
            bench_proto=http1
            bench_target="https://127.0.0.1:$GATEWAY_HTTPS_PORT/echo"
            direct_target="https://127.0.0.1:3447/echo"
            ferrum_config="$SCRIPT_DIR/configs/http1_tls_e2e_perf.yaml"
            envoy_config="$SCRIPT_DIR/configs/envoy/http1_tls.yaml"
            ;;
        ws)
            bench_proto=ws
            bench_target="ws://127.0.0.1:$GATEWAY_HTTP_PORT/ws"
            direct_target="ws://127.0.0.1:3003"
            ferrum_config="$SCRIPT_DIR/configs/ws_perf.yaml"
            envoy_config="$SCRIPT_DIR/configs/envoy/ws.yaml"
            ;;
        grpc)
            bench_proto=grpc
            bench_target="http://127.0.0.1:$GATEWAY_HTTP_PORT"
            direct_target="http://127.0.0.1:50052"
            ferrum_config="$SCRIPT_DIR/configs/grpc_perf.yaml"
            envoy_config="$SCRIPT_DIR/configs/envoy/grpc.yaml"
            ;;
        tcp)
            bench_proto=tcp
            bench_target="127.0.0.1:5010"
            direct_target="127.0.0.1:3004"
            ferrum_config="$SCRIPT_DIR/configs/tcp_perf.yaml"
            envoy_config="$SCRIPT_DIR/configs/envoy/tcp.yaml"
            ;;
        tcp-tls)
            # End-to-end TLS topology, as for http1-tls above: both gateways
            # terminate downstream TLS and originate TLS to the backend on
            # 3444, and the direct baseline (with --tls) hits that port.
            bench_proto=tcp
            bench_target="127.0.0.1:5001"
            direct_target="127.0.0.1:3444"
            ferrum_config="$SCRIPT_DIR/configs/tcp_tls_e2e_perf.yaml"
            envoy_config="$SCRIPT_DIR/configs/envoy/tcp_tls.yaml"
            bench_extra="--tls"
            ;;
        udp)
            bench_proto=udp
            bench_target="127.0.0.1:5003"
            direct_target="127.0.0.1:3005"
            ferrum_config="$SCRIPT_DIR/configs/udp_perf.yaml"
            envoy_config="$SCRIPT_DIR/configs/envoy/udp.yaml"
            ;;
        *)
            echo -e "  ${RED}Unknown protocol for envoy comparison: $p${NC}"
            return 1
            ;;
    esac

    # Override payload size for UDP protocols
    local SAVED_PAYLOAD=$PAYLOAD_SIZE
    case "$p" in
        udp|udp-dtls) PAYLOAD_SIZE=$(udp_payload) ;;
    esac

    echo -e "\n${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BLUE}  ${BOLD}$p${NC}"
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

    # Ferrum Edge
    echo -e "\n  ${MAGENTA}▸ Ferrum Edge${NC}"
    start_gateway "$ferrum_config" "$ferrum_extra"
    sleep 1
    run_bench_capture "ferrum_${p}.json" "Ferrum → $bench_target" "$bench_proto" "$bench_target" $bench_extra
    stop_gateway

    # Envoy
    echo -e "  ${MAGENTA}▸ Envoy${NC}"
    start_envoy "$envoy_config"
    sleep 1
    run_bench_capture "envoy_${p}.json" "Envoy  → $bench_target" "$bench_proto" "$bench_target" $bench_extra
    stop_envoy

    # Direct backend baseline
    echo -e "  ${MAGENTA}▸ Direct backend${NC}"
    run_bench_capture "direct_${p}.json" "Direct → $direct_target" "$bench_proto" "$direct_target" $bench_extra

    # Restore payload size
    PAYLOAD_SIZE=$SAVED_PAYLOAD
}

print_comparison_table() {
    local protocols=("$@")

    BENCH_PAYLOAD_SIZE="$PAYLOAD_SIZE" python3 - "$RESULTS_DIR" "${protocols[@]}" <<'PYEOF'
import json, sys, os

results_dir = sys.argv[1]
protocols = sys.argv[2:]

def load(prefix, proto):
    path = os.path.join(results_dir, f"{prefix}_{proto}.json")
    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None

def fmt_rps(v):
    if v is None: return "N/A"
    return f"{v:,.0f}"

def fmt_us(us):
    if us is None: return "N/A"
    if us >= 1_000_000: return f"{us/1_000_000:.2f}s"
    if us >= 1000: return f"{us/1000:.2f}ms"
    return f"{us}\u03bcs"

def fmt_pct(v):
    if v is None: return "N/A"
    sign = "+" if v > 0 else ""
    return f"{sign}{v:.1f}%"

# ── Through Gateway ──

first = None
for p in protocols:
    first = load("ferrum", p) or load("envoy", p)
    if first: break

print()
print("\033[1m" + "=" * 105 + "\033[0m")
print("\033[1m  Ferrum Edge vs Envoy \u2014 Through-Gateway Comparison\033[0m")
if first:
    print(f"  Duration: {first.get('duration_secs','')}s | Concurrency: {first.get('concurrency','')} | Payload: {os.environ.get('BENCH_PAYLOAD_SIZE', '?')} B (UDP capped at 2048 B)")
print("\033[1m" + "=" * 105 + "\033[0m")
print()

# Python < 3.12 rejects a backslash anywhere inside an f-string's {...}
# expression, so escaped labels are bound to a name first (#7616).
delta_rps = "\u0394 RPS"
hdr = f"| {'Protocol':<14} | {'Ferrum RPS':>12} | {'Envoy RPS':>12} | {delta_rps:>8} | {'Winner':>7} | {'Ferrum P50':>11} | {'Envoy P50':>11} | {'Ferrum P99':>11} | {'Envoy P99':>11} | {'Ferrum Avg':>11} | {'Envoy Avg':>11} |"
sep = f"|{'-'*16}|{'-'*14}|{'-'*14}|{'-'*10}|{'-'*9}|{'-'*13}|{'-'*13}|{'-'*13}|{'-'*13}|{'-'*13}|{'-'*13}|"

print(hdr)
print(sep)

for p in protocols:
    f = load("ferrum", p)
    e = load("envoy", p)
    if not f or not e:
        continue

    f_rps = f["rps"]
    e_rps = e["rps"]
    delta = ((f_rps - e_rps) / e_rps * 100) if e_rps > 0 else 0
    if abs(delta) < 2:
        winner = "~tie"
    elif f_rps > e_rps:
        winner = "\033[32mFerrum\033[0m"
        winner_plain = "Ferrum"
    else:
        winner = "\033[33mEnvoy\033[0m"
        winner_plain = "Envoy"

    # Determine winner string width for alignment
    if abs(delta) < 2:
        w = winner
        w_pad = 7 - len("~tie")
    elif f_rps > e_rps:
        w = winner
        w_pad = 7 - len("Ferrum")
    else:
        w = winner
        w_pad = 7 - len("Envoy")

    print(f"| {p:<14} | {fmt_rps(f_rps):>12} | {fmt_rps(e_rps):>12} | {fmt_pct(delta):>8} | {w}{' '*w_pad} | {fmt_us(f.get('p50_us')):>11} | {fmt_us(e.get('p50_us')):>11} | {fmt_us(f.get('p99_us')):>11} | {fmt_us(e.get('p99_us')):>11} | {fmt_us(f.get('latency_avg_us')):>11} | {fmt_us(e.get('latency_avg_us')):>11} |")

# ── Direct Backend ──

print()
print("\033[1m" + "=" * 70 + "\033[0m")
print("\033[1m  Direct Backend (baseline \u2014 no gateway overhead)\033[0m")
print("\033[1m" + "=" * 70 + "\033[0m")
print()

hdr2 = f"| {'Protocol':<14} | {'RPS':>12} | {'Avg Latency':>12} | {'P50':>9} | {'P99':>9} | {'Max':>9} |"
sep2 = f"|{'-'*16}|{'-'*14}|{'-'*14}|{'-'*11}|{'-'*11}|{'-'*11}|"

print(hdr2)
print(sep2)

for p in protocols:
    d = load("direct", p)
    if not d:
        continue
    print(f"| {p:<14} | {fmt_rps(d['rps']):>12} | {fmt_us(d.get('latency_avg_us')):>12} | {fmt_us(d.get('p50_us')):>9} | {fmt_us(d.get('p99_us')):>9} | {fmt_us(d.get('latency_max_us')):>9} |")

# ── Gateway Overhead ──

print()
print("\033[1m" + "=" * 70 + "\033[0m")
print("\033[1m  Gateway Overhead vs Direct Backend\033[0m")
print("\033[1m" + "=" * 70 + "\033[0m")
print()

hdr3 = f"| {'Protocol':<14} | {'Direct RPS':>12} | {'Ferrum RPS':>12} | {'Ferrum OH':>10} | {'Envoy RPS':>12} | {'Envoy OH':>10} |"
sep3 = f"|{'-'*16}|{'-'*14}|{'-'*14}|{'-'*12}|{'-'*14}|{'-'*12}|"

print(hdr3)
print(sep3)

for p in protocols:
    f = load("ferrum", p)
    e = load("envoy", p)
    d = load("direct", p)
    if not f or not e or not d:
        continue

    d_rps = d["rps"]
    f_oh = ((d_rps - f["rps"]) / d_rps * 100) if d_rps > 0 else 0
    e_oh = ((d_rps - e["rps"]) / d_rps * 100) if d_rps > 0 else 0

    print(f"| {p:<14} | {fmt_rps(d_rps):>12} | {fmt_rps(f['rps']):>12} | {'~'+str(int(f_oh))+'%':>10} | {fmt_rps(e['rps']):>12} | {'~'+str(int(e_oh))+'%':>10} |")

print()
PYEOF
}

run_envoy_comparison() {
    local -a protos

    case "$PROTOCOL" in
        all)
            protos=(http1 http1-tls ws grpc tcp tcp-tls udp)
            echo -e "${YELLOW}Note: HTTP/2, HTTP/3, and UDP+DTLS are skipped for Envoy comparison${NC}"
            echo -e "${YELLOW}  HTTP/2: hyper h2c client incompatible with Envoy on macOS (gRPC covers HTTP/2 semantics)${NC}"
            echo -e "${YELLOW}  HTTP/3, UDP+DTLS: no standard Envoy equivalent${NC}"
            ;;
        http2|http3|udp-dtls)
            echo -e "${RED}$PROTOCOL is not supported by standard Envoy — cannot compare${NC}"
            echo -e "Envoy-supported protocols: ${ENVOY_SUPPORTED}"
            exit 1
            ;;
        *)
            # Check if protocol is envoy-supported
            if echo "$ENVOY_SUPPORTED" | grep -qw "$PROTOCOL"; then
                protos=("$PROTOCOL")
            else
                echo -e "${RED}Unknown protocol: $PROTOCOL${NC}"
                exit 1
            fi
            ;;
    esac

    RESULTS_DIR=$(mktemp -d)

    for p in "${protos[@]}"; do
        envoy_compare_protocol "$p"
    done

    echo -e "\n\n"
    # The measurements are already done: if the report itself fails, keep the
    # raw JSON instead of letting cleanup delete it, and fail the run (#7616).
    if ! print_comparison_table "${protos[@]}"; then
        KEEP_RESULTS=true
        echo -e "${RED}Comparison report failed; raw results kept in $RESULTS_DIR${NC}"
        exit 1
    fi
}

# ── Main ──────────────────────────────────────────────────────────────────────

if $ENVOY_MODE; then
    echo -e "${BLUE}╔══════════════════════════════════════════════╗${NC}"
    echo -e "${BLUE}║  Ferrum Edge vs Envoy — Perf Comparison    ║${NC}"
    echo -e "${BLUE}╚══════════════════════════════════════════════╝${NC}"
    echo ""

    check_envoy
    check_ports_available || exit 1
    build
    start_backend
    ARTIFACTS_OWNED=true

    run_envoy_comparison

    echo -e "\n${GREEN}═══════════════════════════════════════${NC}"
    echo -e "${GREEN}  Comparison completed successfully!${NC}"
    echo -e "${GREEN}═══════════════════════════════════════${NC}"
else
    echo -e "${BLUE}╔══════════════════════════════════════════╗${NC}"
    echo -e "${BLUE}║  Ferrum Edge Multi-Protocol Perf Test ║${NC}"
    echo -e "${BLUE}╚══════════════════════════════════════════╝${NC}"
    echo ""

    check_ports_available || exit 1
    build
    start_backend
    ARTIFACTS_OWNED=true

    case "$PROTOCOL" in
        http1)     test_http1 ;;
        http1-tls) test_http1_tls ;;
        http2)     test_http2 ;;
        http3)     test_http3 ;;
        ws)        test_ws ;;
        grpc)      test_grpc ;;
        tcp)       test_tcp ;;
        tcp-tls)   test_tcp_tls ;;
        udp)       test_udp ;;
        udp-dtls)  test_udp_dtls ;;
        all)
            test_http1;   stop_gateway
            test_http1_tls; stop_gateway
            test_http2;   stop_gateway
            test_http3;   stop_gateway
            test_ws;      stop_gateway
            test_grpc;    stop_gateway
            test_tcp;     stop_gateway
            test_tcp_tls; stop_gateway
            test_udp;     stop_gateway
            test_udp_dtls
            ;;
        *)
            echo -e "${RED}Unknown protocol: $PROTOCOL${NC}"
            echo "Usage: $0 <http1|http1-tls|http2|http3|ws|grpc|tcp|tcp-tls|udp|udp-dtls|all> [options]"
            exit 1
            ;;
    esac

    echo -e "\n${GREEN}═══════════════════════════════════════${NC}"
    echo -e "${GREEN}  All tests completed successfully!${NC}"
    echo -e "${GREEN}═══════════════════════════════════════${NC}"
fi
