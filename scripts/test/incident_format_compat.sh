#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Generate an incident using the current production C++ writer and decode it
# with the Rust integration test. No kernel probes or root privileges needed.

set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: $0 PATH_TO_INCIDENT_FIXTURE" >&2
    exit 2
fi

# Resolve the manifest independently of the caller's current directory.
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture_executable="$1"

# The storage implementation requires a pre-existing, owner-only directory.
# mktemp creates it with private permissions; clean up only this owned dir.
directory="$(mktemp -d)"
trap 'rm -rf -- "$directory"' EXIT
chmod 700 "$directory"

name="$("$fixture_executable" "$directory")"
TIMEMACHINE_CPP_FIXTURE="$directory/$name" \
    cargo test --manifest-path "$root/analyzer/Cargo.toml" --locked \
    --test cpp_fixture live_cpp_writer_fixture -- --ignored --exact

# The second scenario exercises fork, de-thread exec, OOM identity and PID reuse.
name="$("$fixture_executable" "$directory" --reconstruction)"
TIMEMACHINE_RECONSTRUCTION_FIXTURE="$directory/$name" \
    cargo test --manifest-path "$root/analyzer/Cargo.toml" --locked \
    --test reconstruction live_cpp_reconstruction -- --ignored --exact
