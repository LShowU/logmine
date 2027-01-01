"""Turn log lines into a mined, analysed report."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from .analyze import analyze_timeline
from .drain import DrainMiner
from .parser import LogRecord, parse_record, parse_record_lines, starts_record
from .report import ReportData


def read_files(paths: Iterable[str | Path]) -> tuple[list[str], list[str]]:
    """Read all files as text lines (``errors="replace"``); returns ``(lines, names)``."""
    lines: list[str] = []
    names: list[str] = []
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines.extend(handle.readlines())
        names.append(str(path))
    return lines, names


def build_report(
    lines: Iterable[str],
    *,
    files: list[str] | None = None,
    json_field: str | None = None,
    window_seconds: int = 60,
    depth: int = 4,
    sim_threshold: float = 0.5,
    max_children: int = 100,
    top_n: int = 10,
    spike_factor: float = 3.0,
    min_count: int = 3,
    min_errors: int = 3,
    min_error_rate: float = 0.2,
    multiline: bool = False,
    default_year: int | None = None,
) -> ReportData:
    """Parse, mine and analyse ``lines`` in one pass.

    Blank lines are counted but skipped. Raises ``ValueError`` for invalid
    numeric parameters and propagates whatever :class:`DrainMiner` validates.

    With ``multiline=True`` a line that does not start a record (no leading
    timestamp or severity, e.g. a stack-trace frame) is appended to the
    previous record instead of being mined as a record of its own.
    """
    if window_seconds <= 0:
        raise ValueError("window must be a positive number of seconds")
    if top_n <= 0:
        raise ValueError("top must be a positive integer")
    miner = DrainMiner(depth=depth, sim_threshold=sim_threshold, max_children=max_children)

    records: list[LogRecord] = []
    total_lines = 0
    blank_lines = 0
    pending: list[str] = []
    pending_line_no = 0

    def flush() -> None:
        nonlocal pending, pending_line_no
        if not pending:
            return
        record = parse_record_lines(pending, line_no=pending_line_no, json_field=json_field, default_year=default_year)
        records.append(record)
        if record.message:
            miner.add(record.message, severity=record.severity, line_no=pending_line_no)
        pending = []
        pending_line_no = 0

    for raw in lines:
        total_lines += 1
        text = raw.rstrip("\r\n")
        if not text.strip():
            blank_lines += 1
            continue
        if multiline and pending and not starts_record(text, default_year):
            pending.append(text)
            continue
        if multiline:
            flush()
            pending_line_no = total_lines
            pending.append(text)
            continue
        record = parse_record(text, line_no=total_lines, json_field=json_field, default_year=default_year)
        records.append(record)
        if record.message:
            miner.add(record.message, severity=record.severity, line_no=total_lines)
    if multiline:
        flush()

    timeline = analyze_timeline(
        records,
        window_seconds=window_seconds,
        spike_factor=spike_factor,
        min_count=min_count,
        min_errors=min_errors,
        min_error_rate=min_error_rate,
    )
    return ReportData(
        files=list(files or []),
        total_lines=total_lines,
        blank_lines=blank_lines,
        templates=miner.clusters_sorted(),
        timeline=timeline,
        window_seconds=window_seconds,
        top_n=top_n,
        params={
            "depth": depth,
            "sim_threshold": sim_threshold,
            "max_children": max_children,
            "spike_factor": spike_factor,
            "min_count": min_count,
            "min_errors": min_errors,
            "min_error_rate": min_error_rate,
        },
    )
