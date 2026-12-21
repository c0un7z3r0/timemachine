#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Optional live test. A disposable VM is the default; --allow-host explicitly
# permits a development host with sufficient available memory.
# Only a new, bounded cgroup v2 service may trigger OOM. Never exhaust global
# RAM, modify host-wide OOM knobs, or target an existing service.
# A nonzero systemd-run status is expected if the test process is killed.
# Verify the daemon's source=oom log and kernel journal independently.

set -euo pipefail

usage() {
    printf 'Usage: sudo bash %s [--allow-host]\n' "$0"
    printf 'Default: disposable VM only. --allow-host requires at least 2 GiB MemAvailable.\n'
}

fail() {
    printf '%s\n' "$1" >&2
    exit 2
}

# Explicit opt-in; reject unknown, duplicate or combined arguments.
allow_host=false
case $# in
    0) ;;
    1)
        case "$1" in
            --allow-host) allow_host=true ;;
            -h|--help) usage; exit 0 ;;
            *) usage >&2; exit 2 ;;
        esac
        ;;
    *) usage >&2; exit 2 ;;
esac

[[ $EUID == 0 ]] || fail "Run via sudo."

# Require the system manager and unified hierarchy. Do not treat a container
# sharing the host kernel/cgroup namespace as a disposable VM.
for tool in systemd-detect-virt systemd-run stat awk; do
    command -v "$tool" >/dev/null || fail "Missing required command: $tool"
done
[[ -x /usr/bin/python3 ]] || fail "Missing /usr/bin/python3."
if systemd-detect-virt --container --quiet; then
    fail "Refusing to induce OOM inside a container."
fi

test_mode=vm
if ! systemd-detect-virt --vm --quiet; then
    if [[ $allow_host != true ]]; then
        fail "Refusing to induce OOM outside a virtual machine; use --allow-host explicitly."
    fi
    test_mode=host
fi

[[ $(cat /proc/1/comm) == systemd ]] || fail "PID 1 is not systemd."
[[ $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]] \
    || fail "Unified cgroup v2 hierarchy required."
[[ -r /sys/fs/cgroup/cgroup.controllers ]] || fail "Cannot read cgroup controllers."
read -r controllers < /sys/fs/cgroup/cgroup.controllers
[[ " $controllers " == *" memory "* ]] || fail "Memory controller unavailable."

# MemAvailable is a conservative preflight threshold, not a reservation.
# Recheck in the test child immediately before allocation. No sysctls or
# swap configuration outside the new service are changed.
readonly min_available_kib=2097152
if [[ $test_mode == host ]]; then
    mem_available_kib=$(LC_ALL=C awk '$1 == "MemAvailable:" && $3 == "kB" {print $2; exit}' /proc/meminfo)
    [[ $mem_available_kib =~ ^[0-9]+$ ]] || fail "Cannot determine host MemAvailable."
    (( 10#$mem_available_kib >= min_available_kib )) \
        || fail "Host requires at least 2 GiB MemAvailable; refusing allocation."
    printf 'Host mode explicitly enabled; MemAvailable=%s KiB.\n' "$mem_available_kib"
fi

# Unique transient unit; systemd refuses to replace an already existing service.
# Time Machine must be running outside this service's cgroup.
unit="timemachine-oom-test-$$.service"
printf 'Test unit: %s (%s mode; 64 MiB memory, no swap)\n' "$unit" "$test_mode"

# The child verifies its own cgroup identity, membership and exact hard limits
# before allocating. Touch at most 96 MiB of new pages once; no repeat loop.
systemd-run --system --unit="$unit" --wait --collect --pipe \
    --property=MemoryAccounting=yes \
    --property=MemoryMax=64M \
    --property=MemorySwapMax=0 \
    --property=TasksMax=8 \
    --property=OOMScoreAdjust=500 \
    --property=RuntimeMaxSec=20s \
    --property=TimeoutStopSec=5s \
    /usr/bin/python3 -c '
import os
from pathlib import Path
import sys

# Fail closed on missing unified hierarchy, unexpected service or membership.
unit, mode, min_available_kib = sys.argv[1:]
entries = Path("/proc/self/cgroup").read_text().splitlines()
paths = [line[3:] for line in entries if line.startswith("0::")]
if len(paths) != 1 or Path(paths[0]).name != unit:
    sys.exit("Unexpected cgroup; refusing allocation")
group = Path("/sys/fs/cgroup") / paths[0].lstrip("/")
if (group / "cgroup.procs").read_text().split() != [str(os.getpid())]:
    sys.exit("Unexpected processes in test cgroup; refusing allocation")

# Verify actual kernel limits, not just the requested systemd properties.
if ((group / "memory.max").read_text().strip() != "67108864"
        or (group / "memory.swap.max").read_text().strip() != "0"):
    sys.exit("Memory or swap limit not enforced; refusing allocation")

# Host mode checks available memory again just before the bounded workload.
# Concurrent workloads can still change this estimate after the check.
if mode == "host":
    values = [
        line.split()[1:3]
        for line in Path("/proc/meminfo").read_text().splitlines()
        if line.startswith("MemAvailable:")
    ]
    if (len(values) != 1 or len(values[0]) != 2 or values[0][1] != "kB"
            or int(values[0][0]) < int(min_available_kib)):
        sys.exit("Insufficient or unknown host MemAvailable; refusing allocation")

print(f"Verified private test cgroup; process PID={os.getpid()}", flush=True)

# Keep pages resident under the checked memory controller. Bound the total
# allocation even if kernel reclaim or accounting behavior differs.
pages = []
page_size = os.sysconf("SC_PAGE_SIZE")
for _ in range(24):
    chunk = bytearray(4 * 1024 * 1024)
    for offset in range(0, len(chunk), page_size):
        chunk[offset] = 1
    pages.append(chunk)

sys.exit("Allocation finished without an OOM kill; check the kernel journal")
' "$unit" "$test_mode" "$min_available_kib"
