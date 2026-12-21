#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Unprivileged acceptance gate: compile actual recorder/worker/policy tests
# without BPF, execute Rust tests, then roundtrip both C++ writer fixtures.
# Deliberately use a separate build tree; never reconfigure the normal daemon.

set -euo pipefail

if [[ $# != 0 ]]; then
    echo "Usage: bash $0" >&2
    exit 2
fi

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
build="$root/build/mvp-userspace"
manifest="$root/analyzer/Cargo.toml"

# Respect CC/CXX (set them before the first configure of this build tree).
cmake -S "$root" -B "$build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug -DTIMEMACHINE_BUILD_DAEMON=OFF -DBUILD_TESTING=ON
cmake --build "$build"
ctest --test-dir "$build" --output-on-failure

cargo test --manifest-path "$manifest" --locked
cargo build --manifest-path "$manifest" --release --locked
bash "$root/scripts/test/incident_format_compat.sh" "$build/daemon/tests/incident_fixture"

echo "PASS MVP unprivileged acceptance (kernel attachment not tested)"
