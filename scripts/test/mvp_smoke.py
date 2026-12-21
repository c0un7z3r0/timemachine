#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Privileged, bounded end-to-end smoke test for the MVP.

Run on the target Linux host in its initial PID namespace. Never induce
OOM here: --oom-attach checks attachment only. Each run owns a new private
directory and exactly one child daemon at a time; it never signals another
daemon, changes sysctls, deletes captures or modifies system services.
"""

import argparse
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time


def require(condition, message):
    """Raise a diagnostic rather than rely on Python's removable assert."""
    if not condition:
        raise RuntimeError(message)


def read_log(path):
    """Use a separate file descriptor; the daemon can keep appending."""
    return path.read_text(encoding="utf-8", errors="replace")


def wait_log(process, log, predicate, description, timeout=30):
    """Wait for a flushed diagnostic, with a monotonic timeout and exit check."""
    deadline = time.monotonic() + timeout
    while True:
        contents = read_log(log)
        if predicate(contents):
            return contents
        require(process.poll() is None, f"daemon exited while waiting for {description}")
        require(time.monotonic() < deadline, f"timeout waiting for {description}")
        time.sleep(0.05)


def signal_child(process, signum):
    """Only address the owned, unreaped child, never a PID found by name."""
    require(process.poll() is None, "daemon exited before control signal")
    process.send_signal(signum)


def stop_child(process):
    """A normal stop must reap the daemon and leave a successful exit status."""
    signal_child(process, signal.SIGTERM)
    require(process.wait(timeout=30) == 0, "daemon shutdown failed")


def cleanup_child(process):
    """Bound cleanup after a failed test; logs and partial files are retained."""
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        # A forced stop is never a successful smoke test; no unrelated process
        # may be targeted and nothing in the storage directory is removed.
        process.kill()
        process.wait(timeout=10)


def emit_marker():
    """Generate an ordinary fork/exec/exit with a known child PID."""
    child = subprocess.Popen(["/usr/bin/true"])
    try:
        require(child.wait(timeout=5) == 0, "marker executable failed")
        return child.pid
    finally:
        cleanup_child(child)


def decode_fields(line):
    """Decode whitespace-separated key=value diagnostics with no shell eval."""
    return dict(word.split("=", 1) for word in line.split() if "=" in word)


def stats_section(log, name):
    """Read one explicitly named shutdown block, not similarly named OOM stats."""
    marker = f"=== {name} ===\n"
    require(marker in log, f"missing {name}")
    block = log.split(marker, 1)[1].split("\n===", 1)[0]
    return {
        label.strip(): int(value)
        for label, value in re.findall(r"^([^:\n]+):\s*(\d+)\s*$", block, re.M)
    }


def check_shutdown(log, truncated, expected_rejects):
    """Verify ownership recycling and this quiet test's no-loss requirement."""
    incident = stats_section(log, "Incident statistics")
    require(incident["Policy admissions"] == 1, "unexpected admitted trigger")
    require(incident["Captures completed"] == 1, "missing completed capture")
    require(incident["Worker completed"] == 1 and incident["Worker failed"] == 0,
            "storage worker did not succeed")
    require(incident["Captures truncated"] == int(truncated), "wrong truncation count")
    require(incident["Rejected busy"] == expected_rejects, "wrong busy rejection count")
    require(incident["Rejected cooldown"] == expected_rejects,
            "wrong cooldown rejection count")
    require(incident["Rejected capture"] == 0, "unexpected retention rejection")

    collector = stats_section(log, "Collector statistics")
    recorder = stats_section(log, "Chunked Recorder statistics")
    require(collector["Dropped"] == collector["Malformed"] == recorder["Recorder drops"] == 0,
            "smoke run observed process event loss; inspect logs and retry on a quiet host")
    require(collector["Submitted"] == collector["Received"] == recorder["Written"],
            "process event accounting mismatch")
    require(recorder["Pool available"] + recorder["History chunks"] == recorder["Pool capacity"],
            "incident pins not recycled at shutdown")


def analyzer_output(analyzer, command, path, *options):
    """Run the actual offline CLI; any invalid file or command fails the test."""
    result = subprocess.run(
        [str(analyzer), command, str(path), *options],
        text=True, capture_output=True, timeout=60,
    )
    require(result.returncode == 0,
            f"analyzer {command} exited {result.returncode}: {result.stderr.strip()}")
    return result.stdout


def check_marker(analyzer, path, segment, pid):
    """Check all three hooks for the known marker in its ingestion segment."""
    output = analyzer_output(
        analyzer, "timeline", path, "--segment", segment, "--tid", str(pid), "--all"
    )
    kinds = set()
    for line in output.splitlines()[1:]:
        fields = line.split(maxsplit=13)
        require(len(fields) == 14 and fields[1] == segment and int(fields[4]) == pid,
                "timeline output does not match marker filter")
        kinds.add(fields[10])
    require({"fork", "exec", "exit"} <= kinds,
            f"missing marker {pid} lifecycle in {segment}: {sorted(kinds)}")
    tasks = analyzer_output(analyzer, "tasks", path, "--tid", str(pid), "--all")
    require(any(f" tid={pid} " in line and " state=exit-observed " in line
                for line in tasks.splitlines()),
            f"no completed reconstructed epoch for marker {pid}")
    return output, tasks


def check_file(analyzer, directory, log, end_reason, post_seconds, markers):
    """Match the worker's durable commit to one actual file and the Rust decoder."""
    completed = [
        decode_fields(line) for line in log.splitlines()
        if line.startswith("Incident worker finished:")
    ]
    require(len(completed) == 1, "expected exactly one worker completion")
    result = completed[0]
    require(result["status"] == "durable" and result["error"] == result["cleanup_error"] == "0",
            "worker did not confirm durable commit")

    name = result["file"]
    require(re.fullmatch(r"incident-[0-9a-f]{32}-[0-9a-f]{16}\.tmi", name),
            "unexpected incident basename")
    files = list(directory.iterdir())
    require(len(files) == 1 and files[0].name == name and files[0].is_file(),
            "expected one final incident and no temporary files")
    path = directory / name
    require(path.stat().st_size == int(result["file_bytes"]), "file size mismatch")

    verified = analyzer_output(analyzer, "verify", path)
    require(verified.startswith("OK "), "analyzer did not verify incident")
    info_text = analyzer_output(analyzer, "info", path)
    info = dict(line.split("=", 1) for line in info_text.splitlines())
    require(info["trigger_reason"] == "manual" and info["end_reason"] == end_reason,
            "wrong trigger or capture end reason")
    require(info["incident_id"] == result["id"] and info["crc32c"] == result["crc32c"],
            "file metadata does not match worker result")
    require(info["file_bytes"] == result["file_bytes"], "analyzer file size mismatch")
    require(int(info["pre_events"]) > 0 and int(info["post_events"]) > 0,
            "expected events in both segments")
    require(int(info["pre_events"]) + int(info["post_events"]) == int(result["events"]),
            "analyzer event count mismatch")
    require(int(info["deadline_ns"]) - int(info["accepted_ns"]) == post_seconds * 10**9,
            "configured post duration did not reach persisted metadata")
    require(info["complete_kernel_history"] == "unknown", "unexpected completeness claim")

    # Preserve bounded diagnostics for later study; the complete .tmi remains private.
    evidence = [verified, info_text]
    for segment, pid in markers:
        timeline, tasks = check_marker(analyzer, path, segment, pid)
        evidence.extend((f"marker={pid} segment={segment}\n", timeline, tasks))
    tree = analyzer_output(analyzer, "tree", path, "--limit", "20")
    require("tree=observed-creator-candidates" in tree, "missing reconstruction tree")
    victim = analyzer_output(analyzer, "victim", path)
    require("victim=not-oom" in victim, "manual capture reported as an OOM victim")
    evidence.extend((tree, victim))
    (directory.parent / "analysis.txt").write_text("\n".join(evidence), encoding="utf-8")
    print(f"PASS {end_reason}: {path}", flush=True)


def run_case(daemon, analyzer, directory, shutdown, oom_attach):
    """Run a separate daemon session per capture termination mode.

    The deadline case also exercises busy/cooldown rejection. The shutdown
    case uses a longer window to avoid a racing deadline on a loaded host.
    """
    storage = directory / "incidents"
    storage.mkdir(mode=0o700, parents=True)
    log = directory / "daemon.log"
    post_seconds = 6 if not shutdown else 60
    cooldown_seconds = 60
    command = [
        str(daemon), "--chunked", "--storage-dir", str(storage),
        "--post-seconds", str(post_seconds), "--cooldown-seconds", str(cooldown_seconds),
    ]
    if oom_attach:
        command.append("--oom")

    with log.open("wb") as stream:
        process = subprocess.Popen(
            command, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            wait_log(process, log, lambda text: (
                "Time Machine collector started (chunked)" in text
                and f"Incident policy: post_ns={post_seconds * 10**9} cooldown_ns={cooldown_seconds * 10**9}" in text
                and (not oom_attach or "OOM trigger enabled:" in text)
            ), "readiness")

            pre_pid = emit_marker()
            # Allow the batch loop to ingest the pre-marker; the later timeline
            # check, not the sleep itself, proves which segment owns its events.
            time.sleep(0.5)
            signal_child(process, signal.SIGUSR1)
            wait_log(process, log, lambda text: any(
                line.startswith("Incident accepted:") and "source=manual" in line
                for line in text.splitlines()
            ), "manual admission")

            if not shutdown:
                signal_child(process, signal.SIGUSR1)
                wait_log(process, log, lambda text: text.count("Incident request rejected") == 1,
                         "busy rejection", timeout=5)

            post_pid = emit_marker()
            time.sleep(0.5)
            if shutdown:
                stop_child(process)
            else:
                wait_log(process, log, lambda text: "Incident worker finished:" in text,
                         "worker completion", timeout=30)
                signal_child(process, signal.SIGUSR1)
                wait_log(process, log, lambda text: text.count("Incident request rejected") == 2,
                         "cooldown rejection", timeout=5)
                stop_child(process)
        finally:
            cleanup_child(process)

    contents = read_log(log)
    check_shutdown(contents, truncated=shutdown, expected_rejects=0 if shutdown else 1)
    check_file(analyzer, storage, contents, "shutdown" if shutdown else "deadline",
               post_seconds, [("pre", pre_pid), ("post", post_pid)])


def main():
    """Validate binaries and create a private evidence bundle for this run."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=Path, help="built timemachined executable")
    parser.add_argument("analyzer", type=Path, help="built timemachine executable")
    parser.add_argument("--oom-attach", action="store_true",
                        help="also load the OOM hook; does not induce OOM")
    args = parser.parse_args()
    require(os.geteuid() == 0, "run the live smoke test via sudo on the target host")
    daemon, analyzer = args.daemon.resolve(), args.analyzer.resolve()
    for path in (daemon, analyzer):
        require(path.is_file() and os.access(path, os.X_OK), f"not executable: {path}")

    # Keep telemetry root-private regardless of the invoking shell's umask.
    os.umask(0o077)
    directory = Path(tempfile.mkdtemp(prefix="timemachine-mvp-"))
    print(f"Private test artifacts: {directory}", flush=True)
    try:
        run_case(daemon, analyzer, directory / "deadline", False, args.oom_attach)
        run_case(daemon, analyzer, directory / "shutdown", True, args.oom_attach)
    except BaseException:
        print(f"Smoke test incomplete; inspect retained logs in {directory}", file=sys.stderr)
        raise
    print("PASS MVP manual end-to-end smoke (OOM injection not tested)", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError, KeyError, ValueError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
