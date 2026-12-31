"""Severity statistics, fixed-window timelines and median-based anomaly rules."""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass
from datetime import datetime, timedelta

from .parser import ERROR_SEVERITIES, LogRecord

_EPOCH = datetime(1970, 1, 1)


@dataclass
class WindowStats:
    start: datetime
    total: int = 0
    errors: int = 0

    @property
    def error_rate(self) -> float:
        return self.errors / self.total if self.total else 0.0


@dataclass
class Anomaly:
    kind: str  # "volume_spike" or "error_spike"
    window_start: datetime
    detail: str
    value: float = 0.0
    baseline: float = 0.0
    ratio: float = 1.0


@dataclass
class Timeline:
    window_seconds: int
    total_records: int
    with_timestamps: int
    severity_counts: dict[str, int]
    windows: list[WindowStats]
    anomalies: list[Anomaly]


def severity_counts(records: list[LogRecord]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        if record.severity:
            counts[record.severity] = counts.get(record.severity, 0) + 1
    return dict(sorted(counts.items()))


def is_error(record: LogRecord) -> bool:
    return record.severity in ERROR_SEVERITIES


def bucket_windows(records: list[LogRecord], window_seconds: int) -> list[WindowStats]:
    """Group timestamped records into fixed windows (sparse: empty windows are omitted)."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    buckets: dict[int, WindowStats] = {}
    for record in records:
        if record.timestamp is None:
            continue
        seconds = math.floor((record.timestamp - _EPOCH).total_seconds())
        index = seconds // window_seconds
        stats = buckets.get(index)
        if stats is None:
            stats = WindowStats(start=_EPOCH + timedelta(seconds=index * window_seconds))
            buckets[index] = stats
        stats.total += 1
        if is_error(record):
            stats.errors += 1
    return [buckets[index] for index in sorted(buckets)]


def detect_volume_spikes(windows: list[WindowStats], *, factor: float = 3.0, min_count: int = 3) -> list[Anomaly]:
    """Flag windows whose line count is at least ``factor`` x the median of the other windows."""
    anomalies: list[Anomaly] = []
    if len(windows) < 3:
        return anomalies
    totals = [window.total for window in windows]
    for index, window in enumerate(windows):
        baseline = statistics.median(totals[:index] + totals[index + 1 :])
        if baseline <= 0:
            continue
        ratio = window.total / baseline
        if window.total >= min_count and ratio >= factor:
            anomalies.append(
                Anomaly(
                    kind="volume_spike",
                    window_start=window.start,
                    detail=f"{window.total} lines vs median {baseline:g} in other windows ({ratio:.1f}x)",
                    value=float(window.total),
                    baseline=float(baseline),
                    ratio=ratio,
                )
            )
    return anomalies


def detect_error_spikes(
    windows: list[WindowStats],
    *,
    min_errors: int = 3,
    min_error_rate: float = 0.2,
    factor: float = 2.0,
) -> list[Anomaly]:
    """Flag windows with many errors relative to their volume and to other windows."""
    anomalies: list[Anomaly] = []
    if len(windows) < 3:
        return anomalies
    errors = [window.errors for window in windows]
    for index, window in enumerate(windows):
        if window.errors < min_errors or window.error_rate < min_error_rate:
            continue
        baseline = statistics.median(errors[:index] + errors[index + 1 :])
        if baseline > 0 and window.errors < baseline * factor:
            continue
        ratio = window.errors / baseline if baseline > 0 else float(window.errors)
        anomalies.append(
            Anomaly(
                kind="error_spike",
                window_start=window.start,
                detail=(
                    f"{window.errors} errors ({window.error_rate:.0%} of {window.total} lines), "
                    f"median {baseline:g} errors in other windows"
                ),
                value=float(window.errors),
                baseline=float(baseline),
                ratio=ratio,
            )
        )
    return anomalies


def analyze_timeline(
    records: list[LogRecord],
    *,
    window_seconds: int = 60,
    spike_factor: float = 3.0,
    min_count: int = 3,
    min_errors: int = 3,
    min_error_rate: float = 0.2,
) -> Timeline:
    windows = bucket_windows(records, window_seconds)
    anomalies = detect_volume_spikes(windows, factor=spike_factor, min_count=min_count) + detect_error_spikes(
        windows, min_errors=min_errors, min_error_rate=min_error_rate
    )
    anomalies.sort(key=lambda anomaly: (anomaly.window_start, anomaly.kind))
    return Timeline(
        window_seconds=window_seconds,
        total_records=len(records),
        with_timestamps=sum(1 for record in records if record.timestamp is not None),
        severity_counts=severity_counts(records),
        windows=windows,
        anomalies=anomalies,
    )
