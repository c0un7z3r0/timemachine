// SPDX-License-Identifier: BSD-2-Clause

//! Offline CLI; diagnostics go to stderr and validated records to stdout.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use timemachine::{
    EpochState, EventKind, EventRef, Incident, Reconstruction, Segment, Summary, TaskId,
    TriggerVictim, inspect,
};

/// Limits printing, not validation: even a one-row timeline verifies the file.
const DEFAULT_LIMIT: usize = 100;
const USAGE: &str = "Usage:
  timemachine verify FILE
  timemachine info FILE
  timemachine timeline FILE [--segment pre|post|all] [--tid N] [--tgid N]
      [--type fork|exec|exit|unknown] [--limit N | --all]
  timemachine tasks FILE [--tid N] [--tgid N] [--limit N | --all]
  timemachine tree FILE [--limit N | --all]
  timemachine victim FILE [--limit N | --all]

Timeline preserves ingestion order; delta_ns is relative to the trigger.
Reconstruction uses sampled timestamp order, then original sequence.
Default output limit: 100 matching rows.";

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

/// Reconstruction filters affect output only; the graph always uses all records.
struct ReconstructionOptions {
    tid: Option<u32>,
    tgid: Option<u32>,
    limit: usize,
}

/// Parse common reconstruction options. A tree cannot be filtered by TID
/// without changing its context, so those filters are exclusive to tasks.
fn parse_reconstruction_options(
    mut args: impl Iterator<Item = OsString>,
    allow_filters: bool,
) -> Result<ReconstructionOptions, String> {
    let mut options = ReconstructionOptions {
        tid: None,
        tgid: None,
        limit: DEFAULT_LIMIT,
    };
    let mut explicit_limit = false;

    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--all") => {
                if explicit_limit {
                    return Err("use only one --limit or --all".into());
                }
                options.limit = usize::MAX;
                explicit_limit = true;
            }
            Some("--limit") => {
                if explicit_limit {
                    return Err("use only one --limit or --all".into());
                }
                let value = args.next().ok_or("missing limit")?;
                options.limit = value
                    .to_str()
                    .ok_or("invalid limit")?
                    .parse()
                    .map_err(|_| "invalid limit")?;
                explicit_limit = true;
            }
            Some("--tid" | "--tgid") if allow_filters => {
                let value = args.next().ok_or("missing task ID")?;
                let id = value
                    .to_str()
                    .ok_or("invalid task ID")?
                    .parse::<u32>()
                    .map_err(|_| "invalid task ID")?;
                if flag == "--tid" {
                    options.tid = Some(id);
                } else {
                    options.tgid = Some(id);
                }
            }
            _ => return Err("unknown reconstruction option".into()),
        }
    }

    Ok(options)
}

/// Parsed commands own the original OS-string path, even if not UTF-8.
enum Command {
    Help,
    Version,
    Verify(PathBuf),
    Info(PathBuf),
    Timeline(PathBuf, TimelineOptions),
    Tasks(PathBuf, ReconstructionOptions),
    Tree(PathBuf, ReconstructionOptions),
    Victim(PathBuf, ReconstructionOptions),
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
        Some("tasks") => Ok(Command::Tasks(
            path,
            parse_reconstruction_options(args, true)?,
        )),
        Some("tree") => Ok(Command::Tree(
            path,
            parse_reconstruction_options(args, false)?,
        )),
        Some("victim") => Ok(Command::Victim(
            path,
            parse_reconstruction_options(args, false)?,
        )),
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

/// Render bounded comm bytes as quoted ASCII without allocating a String.
fn write_comm(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    out.write_all(b"\"")?;
    for &byte in bytes {
        for escaped in std::ascii::escape_default(byte) {
            out.write_all(&[escaped])?;
        }
    }
    out.write_all(b"\"")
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
        write!(out, "{} {} {} {} {} {} {} {} {} {} {} {} {} ",
            event.sequence, event.segment, event.relative_ns(trigger), event.timestamp_ns(),
            event.tid(), event.tgid(), event.start_time_ns(), event.parent_tid(),
            event.cpu(), event.cgroup_id(), event.kind(), event.flags(), event.data())?;
        write_comm(out, event.comm_name())?;
        writeln!(out)?;
    }
    Ok(())
}

/// Expose confidence limits and work counters consistently across commands.
fn write_reconstruction_summary(out: &mut impl Write, graph: &Reconstruction<'_>) -> io::Result<()> {
    let stats = graph.stats();
    writeln!(
        out,
        "reconstruction_order=timestamp,sequence complete_kernel_history=unknown"
    )?;
    writeln!(
        out,
        "epochs={} assigned={} unknown={} invalid={} timestamp_regressions={}",
        graph.epochs().len(),
        stats.assigned,
        stats.unknown,
        stats.invalid,
        stats.timestamp_regressions
    )?;
    writeln!(
        out,
        "creator_candidates={} unresolved_creators={} replaced={} exec_tid_changes={} exec_sources_linked={}",
        stats.linked_creators,
        stats.unresolved_creators,
        stats.replaced,
        stats.exec_tid_changes,
        stats.linked_exec_sources
    )
}

/// Print an optional candidate ID without allocating an intermediate string.
fn write_candidate(out: &mut impl Write, label: &str, id: Option<TaskId>) -> io::Result<()> {
    match id {
        Some(id) => write!(out, " {label}={id}"),
        None => write!(out, " {label}=-"),
    }
}

/// Show the evidence attached to an epoch. Boundary may be another epoch's
/// record; only ExitObserved denotes an explicit exit in the current epoch.
fn write_epoch(
    out: &mut impl Write,
    graph: &Reconstruction<'_>,
    id: TaskId,
) -> io::Result<()> {
    let node = graph.get(id).expect("from graph iterator");
    let incident = graph.incident();
    let first = incident.event_at(node.first_index()).expect("first record");
    let last = incident.event_at(node.last_index()).expect("last record");
    let key = node.key();

    write!(
        out,
        "id={id} tid={} tgid={} start_ns={} state={} observations={} first_seq={} last_seq={} first_ns={} last_ns={} first_kind={} last_kind={}",
        key.tid,
        key.tgid,
        key.start_time_ns,
        node.state(),
        node.observations(),
        first.sequence,
        last.sequence,
        first.timestamp_ns(),
        last.timestamp_ns(),
        first.kind(),
        last.kind()
    )?;
    if let Some(index) = node.boundary_index() {
        let boundary = incident.event_at(index).expect("boundary record");
        write!(out, " boundary_seq={}", boundary.sequence)?;
    } else {
        write!(out, " boundary_seq=-")?;
    }
    if first.kind() == EventKind::Fork {
        write!(out, " creator_tid={}", first.parent_tid())?;
    } else {
        write!(out, " creator_tid=-")?;
    }
    write_candidate(out, "creator_candidate", node.creator())?;
    write_candidate(out, "leader_candidate", node.leader_candidate())?;
    if first.kind() == EventKind::Exec {
        write!(out, " exec_old_tid={}", first.data())?;
    } else {
        write!(out, " exec_old_tid=-")?;
    }
    write_candidate(out, "exec_from_candidate", node.exec_from())?;
    if node.state() == EpochState::ExitObserved {
        write!(out, " exit_code_raw={}", last.data())?;
    } else {
        write!(out, " exit_code_raw=-")?;
    }
    out.write_all(b" comm=")?;
    write_comm(out, last.comm_name())?;
    writeln!(out)
}

/// Flat observations with output-only filters; candidate IDs retain context.
fn write_tasks(
    out: &mut impl Write,
    graph: &Reconstruction<'_>,
    options: &ReconstructionOptions,
) -> io::Result<()> {
    write_reconstruction_summary(out, graph)?;
    let mut matching = 0usize;
    for (id, node) in graph.epochs() {
        let key = node.key();
        if options.tid.is_none_or(|tid| tid == key.tid)
            && options.tgid.is_none_or(|tgid| tgid == key.tgid)
        {
            if matching < options.limit {
                write_epoch(out, graph, id)?;
            }
            matching += 1;
        }
    }
    writeln!(out, "matching_epochs={matching} shown={}", matching.min(options.limit))
}

/// Display the candidate creator forest. Limit indentation for adversarially
/// deep chains; explicit depth retains information without quadratic output.
fn write_tree(
    out: &mut impl Write,
    graph: &Reconstruction<'_>,
    options: &ReconstructionOptions,
) -> io::Result<()> {
    write_reconstruction_summary(out, graph)?;
    writeln!(out, "tree=observed-creator-candidates (not real-parent ancestry)")?;
    for entry in graph.tree().take(options.limit) {
        for _ in 0..entry.depth.min(12) {
            out.write_all(b"  ")?;
        }
        write!(out, "depth={} ", entry.depth)?;
        write_epoch(out, graph, entry.id)?;
    }
    let count = graph.epochs().len();
    writeln!(out, "epochs={count} shown={}", count.min(options.limit))
}

/// Exact tuple candidates only; a matching observation is not proof of death.
fn write_victim(
    out: &mut impl Write,
    graph: &Reconstruction<'_>,
    options: &ReconstructionOptions,
) -> io::Result<()> {
    write_reconstruction_summary(out, graph)?;
    match graph.victim() {
        TriggerVictim::NotOom => return writeln!(out, "victim=not-oom"),
        TriggerVictim::Incomplete => return writeln!(out, "victim=incomplete-identity"),
        TriggerVictim::Identity(key) => writeln!(
            out,
            "victim_tid={} victim_tgid={} victim_start_ns={} trigger_ns={}",
            key.tid,
            key.tgid,
            key.start_time_ns,
            graph.incident().summary().header().trigger_timestamp_ns
        )?,
    }

    let mut count = 0usize;
    for candidate in graph.victim_matches() {
        if count < options.limit {
            write!(out, "trigger_position={} ", candidate.position)?;
            write_epoch(out, graph, candidate.id)?;
        }
        count += 1;
    }
    writeln!(out, "exact_tuple_candidates={count} shown={}", count.min(options.limit))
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
        Command::Tasks(path, options) => {
            let incident = Incident::open(path)?;
            let graph = Reconstruction::build(&incident)?;
            write_tasks(out, &graph, &options)?;
        }
        Command::Tree(path, options) => {
            let incident = Incident::open(path)?;
            let graph = Reconstruction::build(&incident)?;
            write_tree(out, &graph, &options)?;
        }
        Command::Victim(path, options) => {
            let incident = Incident::open(path)?;
            let graph = Reconstruction::build(&incident)?;
            write_victim(out, &graph, &options)?;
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
