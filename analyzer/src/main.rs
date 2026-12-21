// SPDX-License-Identifier: BSD-2-Clause

//! Offline CLI; diagnostics go to stderr and validated records to stdout.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use timemachine::{EventKind, EventRef, Incident, Segment, Summary, inspect};

/// Limits printing, not validation: even a one-row timeline verifies the file.
const DEFAULT_LIMIT: usize = 100;
const USAGE: &str = "Usage:
  timemachine verify FILE
  timemachine info FILE
  timemachine timeline FILE [--segment pre|post|all] [--tid N] [--tgid N]
      [--type fork|exec|exit|unknown] [--limit N | --all]

Timeline preserves ingestion order; delta_ns is relative to the trigger.
Default output limit: 100 matching records.";

/// Event type filter; Unknown selects every unrecognized numeric type.
#[derive(Clone, Copy)]
enum KindFilter {
    Fork,
    Exec,
    Exit,
    Unknown,
}

/// Cold-path options; filters are evaluated before applying the output limit.
struct TimelineOptions {
    segment: Option<Segment>,
    tid: Option<u32>,
    tgid: Option<u32>,
    kind: Option<KindFilter>,
    limit: usize,
}

impl TimelineOptions {
    /// Match by field only when that filter was requested.
    fn matches(&self, event: &EventRef<'_>) -> bool {
        self.segment.is_none_or(|segment| event.segment == segment)
            && self.tid.is_none_or(|tid| event.tid() == tid)
            && self.tgid.is_none_or(|tgid| event.tgid() == tgid)
            && self.kind.is_none_or(|kind| {
                matches!(
                    (kind, event.kind()),
                    (KindFilter::Fork, EventKind::Fork)
                        | (KindFilter::Exec, EventKind::Exec)
                        | (KindFilter::Exit, EventKind::Exit)
                        | (KindFilter::Unknown, EventKind::Unknown(_))
                )
            })
    }
}

/// Parsed commands own the original OS-string path, even if not UTF-8.
enum Command {
    Help,
    Version,
    Verify(PathBuf),
    Info(PathBuf),
    Timeline(PathBuf, TimelineOptions),
}

/// Parse command arguments; an invalid option never initiates file I/O.
fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let command = args.next().ok_or("missing command")?;
    if command == "--help" || command == "-h" || command == "--version" {
        if args.next().is_some() {
            return Err("unexpected arguments".into());
        }
        return Ok(if command == "--version" { Command::Version } else { Command::Help });
    }
    let path = PathBuf::from(args.next().ok_or("missing file")?);
    match command.to_str() {
        Some("verify" | "info") => {
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            Ok(if command == "verify" { Command::Verify(path) } else { Command::Info(path) })
        }
        Some("timeline") => {
            let mut options = TimelineOptions {
                segment: None, tid: None, tgid: None, kind: None, limit: DEFAULT_LIMIT,
            };
            let mut explicit_limit = false;
            while let Some(flag) = args.next() {
                if flag == "--all" {
                    if explicit_limit {
                        return Err("use only one --limit or --all".into());
                    }
                    options.limit = usize::MAX;
                    explicit_limit = true;
                    continue;
                }

                let value = args.next().ok_or("missing option value")?;
                let value = value.to_str().ok_or("option value must be UTF-8")?;
                match flag.to_str() {
                    Some("--segment") => options.segment = match value {
                        "pre" => Some(Segment::Pre),
                        "post" => Some(Segment::Post),
                        "all" => None,
                        _ => return Err("invalid segment".into()),
                    },
                    Some("--tid") => options.tid = Some(value.parse().map_err(|_| "invalid TID")?),
                    Some("--tgid") => options.tgid = Some(value.parse().map_err(|_| "invalid TGID")?),
                    Some("--type") => options.kind = Some(match value {
                        "fork" => KindFilter::Fork,
                        "exec" => KindFilter::Exec,
                        "exit" => KindFilter::Exit,
                        "unknown" => KindFilter::Unknown,
                        _ => return Err("invalid event type".into()),
                    }),
                    Some("--limit") => {
                        if explicit_limit {
                            return Err("use only one --limit or --all".into());
                        }
                        options.limit = value.parse().map_err(|_| "invalid limit")?;
                        explicit_limit = true;
                    }
                    _ => return Err("unknown timeline option".into()),
                }
            }
            Ok(Command::Timeline(path, options))
        }
        _ => Err("unknown command".into()),
    }
}

/// Render opaque identifiers byte-for-byte, without UUID endian conversions.
fn write_id(out: &mut impl Write, name: &str, bytes: &[u8; 16]) -> io::Result<()> {
    write!(out, "{name}=")?;
    for byte in bytes {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)
}

/// Explain the verified metadata without interpreting monotonic time as UTC.
fn write_info(out: &mut impl Write, info: &Summary) -> io::Result<()> {
    let h = info.header();
    writeln!(out, "format=1.0\nincident_id={}", h.incident_id)?;
    write_id(out, "session_id", &h.session_id)?;
    write_id(out, "boot_id", &h.boot_id)?;
    writeln!(out, "trigger_reason={}\nend_reason={}", h.trigger_reason, h.capture_end_reason)?;
    writeln!(out, "trigger_ns={}\naccepted_ns={}\ndeadline_ns={}\nfinalized_ns={}",
        h.trigger_timestamp_ns, h.accepted_at_ns, h.deadline_ns, h.finalized_at_ns)?;
    writeln!(out, "trigger_tid={}\ntrigger_tgid={}\ntrigger_task_start_ns={}",
        h.trigger_tid, h.trigger_tgid, h.trigger_task_start_time_ns)?;
    writeln!(out, "pre_events={}\npost_events={}\nfirst_sequence={}\nend_sequence={}",
        h.pre_event_count, h.post_event_count, h.first_sequence, h.end_sequence)?;
    writeln!(out, "payload_bytes={}\nfile_bytes={}\ncrc32c={:08x}\ncomplete_kernel_history=unknown",
        info.payload_bytes(), info.file_size(), info.checksum())
}

/// Write only verified events, escaping raw comm bytes instead of printing
/// terminal controls or requiring a UTF-8 conversion. One output buffer is
/// shared by every row; no per-event String or Vec is created.
fn write_timeline(
    out: &mut impl Write,
    incident: &Incident,
    options: &TimelineOptions,
) -> io::Result<()> {
    let trigger = incident.summary().header().trigger_timestamp_ns;
    writeln!(out, "sequence segment delta_ns timestamp_ns tid tgid start_ns parent_tid cpu cgroup type flags data comm")?;
    for event in incident.events().filter(|e| options.matches(e)).take(options.limit) {
        write!(out, "{} {} {} {} {} {} {} {} {} {} {} {} {} \"",
            event.sequence, event.segment, event.relative_ns(trigger), event.timestamp_ns(),
            event.tid(), event.tgid(), event.start_time_ns(), event.parent_tid(),
            event.cpu(), event.cgroup_id(), event.kind(), event.flags(), event.data())?;
        for &byte in event.comm_name() {
            for escaped in std::ascii::escape_default(byte) {
                out.write_all(&[escaped])?;
            }
        }
        writeln!(out, "\"")?;
    }
    Ok(())
}

/// Execute command against a buffered output sink. Read errors and output
/// errors retain their independent causes via the standard Error trait.
fn run(command: Command, out: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Command::Help => writeln!(out, "{USAGE}")?,
        Command::Version => writeln!(out, "timemachine {}", env!("CARGO_PKG_VERSION"))?,
        Command::Verify(path) => {
            let summary = inspect(path)?;
            writeln!(out, "OK events={} bytes={} crc32c={:08x}",
                summary.event_count(), summary.file_size(), summary.checksum())?;
        }
        Command::Info(path) => write_info(out, &inspect(path)?)?,
        Command::Timeline(path, options) => {
            write_timeline(out, &Incident::open(path)?, &options)?;
        }
    }
    out.flush()?;
    Ok(())
}

/// Exit 2 for usage, 1 for invalid files or I/O, 0 for successful completion.
/// A downstream pipe consumer may exit early; BrokenPipe is not corruption.
fn main() -> ExitCode {
    let command = match parse(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("{error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    match run(command, &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) => {
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("timemachine: {error}");
            ExitCode::FAILURE
        }
    }
}
