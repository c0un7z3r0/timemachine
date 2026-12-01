
#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

ITERATIONS="${ITERATIONS:-100000}"
REPETITIONS="${REPETITIONS:-5}"
MODE="${MODE:-fork}"

COLLECTOR_CPU="${COLLECTOR_CPU:-8}"
WORKLOAD_CPU="${WORKLOAD_CPU:-12}"

RESULTS="${ROOT}/build/benchmark-results/$(date +%Y%m%d-%H%M%S)"

WORKLOAD="${ROOT}/build/bench-x86-64/workloads/process_churn"

EVENTS="task-clock,context-switches,cpu-migrations,page-faults"
EVENTS+=",cpu_core/cycles/,cpu_core/instructions/"

DAEMON_PID=""
PERF_PID=""

cleanup() {
    if [[ -n "${PERF_PID}" ]]; then
        kill -INT "${PERF_PID}" 2>/dev/null || true
        wait "${PERF_PID}" 2>/dev/null || true
        PERF_PID=""
    fi

    if [[ -n "${DAEMON_PID}" ]]; then
        kill -TERM "${DAEMON_PID}" 2>/dev/null || true
        wait "${DAEMON_PID}" 2>/dev/null || true
        DAEMON_PID=""
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if (( EUID != 0 )); then
    echo "Run this benchmark with sudo" >&2
    exit 1
fi

mkdir -p "${RESULTS}"

run_workload() {
    local output="$1"

    perf stat \
        -x ';' \
        -e "${EVENTS}" \
        -o "${output}.workload.perf" \
        -- taskset -c "${WORKLOAD_CPU}" \
        "${WORKLOAD}" "${ITERATIONS}" "${MODE}" \
        > "${output}.workload.log"
}

run_case() {
    local name="$1"
    local arch="$2"
    shift 2

    local output="${RESULTS}/${name}"
    local daemon="${ROOT}/build/bench-${arch}/daemon/timemachined"

    echo "Running ${name}"

    taskset -c "${COLLECTOR_CPU}" \
        "${daemon}" "$@" \
        > "${output}.daemon.log" 2>&1 &

    DAEMON_PID=$!

    local ready=0

    for ((attempt = 0; attempt < 200; ++attempt)); do
        if ! kill -0 "${DAEMON_PID}" 2>/dev/null; then
            echo "Daemon exited unexpectedly" >&2
            cat "${output}.daemon.log"
            exit 1
        fi

        if grep -q "Time Machine collector started" \
            "${output}.daemon.log"; then
            ready=1
            break
        fi

        sleep 0.05
    done

    if (( ready == 0 )); then
        echo "Daemon readiness timeout" >&2
        exit 1
    fi

    perf stat \
        -x ';' \
        -e "${EVENTS}" \
        -p "${DAEMON_PID}" \
        -o "${output}.daemon.perf" &

    PERF_PID=$!

    sleep 0.2

    if ! kill -0 "${PERF_PID}" 2>/dev/null; then
        echo "perf failed to start" >&2
        exit 1
    fi

    run_workload "${output}"

    kill -INT "${PERF_PID}"
    wait "${PERF_PID}" || true
    PERF_PID=""

    kill -TERM "${DAEMON_PID}"
    wait "${DAEMON_PID}"
    DAEMON_PID=""
}

for ((i = 1; i <= REPETITIONS; ++i)); do
    echo "=== Repetition ${i}/${REPETITIONS} ==="

    run_workload "${RESULTS}/baseline-${i}"

    run_case "sse-count-${i}" x86-64 --count-only
    run_case "sse-record-${i}" x86-64

    run_case "native-count-${i}" native --count-only
    run_case "native-record-${i}" native
done

echo "Results: ${RESULTS}"
