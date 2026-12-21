#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Optional live test in a disposable VM only. Launch a bounded process in a
# separate cgroup v2 service; never exhaust host RAM or change global OOM knobs.
# A nonzero systemd-run status is expected if the test process is killed.
# Verify the daemon's source=oom log and the kernel journal independently.

set -euo pipefail

if [[ $# != 0 ]]; then
    echo "Usage (disposable VM only): sudo bash $0" >&2
    exit 2
fi

if ! systemd-detect-virt --vm --quiet; then
    echo "Refusing to induce OOM outside a virtual machine." >&2
    exit 2
fi

if [[ $EUID != 0 ]]; then
    echo "Run inside a disposable VM via sudo." >&2
    exit 2
fi

# Unique unit; systemd refuses to replace an already existing service.
unit="timemachine-oom-test-$$.service"
echo "Test unit: $unit (64 MiB memory, no swap)"

# The child verifies its *own* cgroup's hard limits before allocating
# and touches no more than 96 MiB of newly allocated memory. No repeat loop.
systemd-run --unit="$unit" --wait --collect --pipe \
    --property=MemoryMax=64M \
    --property=MemorySwapMax=0 \
    --property=OOMScoreAdjust=500 \
    --property=RuntimeMaxSec=20s \
    /usr/bin/python3 -c '
import os
from pathlib import Path
import sys

# Fail closed on missing unified hierarchy, unexpected service or limits.
entries = Path("/proc/self/cgroup").read_text().splitlines()
paths = [line[3:] for line in entries if line.startswith("0::")]
if len(paths) != 1 or Path(paths[0]).name != sys.argv[1]:
    sys.exit("Unexpected cgroup; refusing allocation")
group = Path("/sys/fs/cgroup") / paths[0].lstrip("/")
if ((group / "memory.max").read_text().strip() != "67108864"
        or (group / "memory.swap.max").read_text().strip() != "0"):
    sys.exit("Memory or swap limit not enforced; refusing allocation")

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
' "$unit"
