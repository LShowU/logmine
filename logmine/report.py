"""Report model and text / Markdown / JSON renderers."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime

from .analyze import Timeline
from .drain import LogCluster

LABEL_WIDTH = 160


@dataclass
class ReportData:
    files: list[str]
    total_lines: int
    blank_lines: int
    templates: list[LogCluster]
    timeline: Timeline
    window_seconds: int
    top_n: int
    params: dict = field(default_factory=dict)

    @property
    def top_templates(self) -> list[LogCluster]:
        return self.templates[: self.top_n]

    @property
    def error_lines(self) -> int:
        counts = self.timeline.severity_counts
        return sum(counts.get(severity, 0) for severity in ("ERROR", "CRITICAL"))

    @property
    def severity_total(self) -> int:
        return sum(self.timeline.severity_counts.values())

    @property
    def error_share(self) -> float:
        total = self.severity_total
        return self.error_lines / total if total else 0.0


def _fmt_ts(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def _clip(text: str, limit: int = LABEL_WIDTH) -> str:
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _md_inline(text: str) -> str:
    """Make text safe for a Markdown inline-code span."""
    return text.replace("`", "'")


def render_text(data: ReportData) -> str:
    timeline = data.timeline
    files = ", ".join(data.files) if data.files else "(input)"
    lines = [
        f"logmine: {len(data.files)} file(s), {data.total_lines} lines, {len(data.templates)} templates",
        f"input: {files}",
        "",
    ]

    if timeline.severity_counts:
        lines.append("severity: " + ", ".join(f"{name} {count}" for name, count in timeline.severity_counts.items()))
        lines.append(f"error lines: {data.error_lines} ({data.error_share:.1%} of classified lines)")
    else:
        lines.append("severity: no severity tokens found")
    lines.append("")

    lines.append(f"top templates ({len(data.top_templates)} of {len(data.templates)})")
    if not data.top_templates:
        lines.append("  (no lines)")
    for rank, cluster in enumerate(data.top_templates, 1):
        severity = f"  {cluster.top_severity}" if cluster.top_severity else ""
        lines.append(f"  {rank:>2}. {cluster.count:>5}x{severity}  {cluster.template_str}")
        if cluster.sample:
            lines.append(f"        e.g. {_clip(cluster.sample)}")
    lines.append("")

    lines.append(
        f"timeline ({data.window_seconds}s windows, {len(timeline.windows)} with data, "
        f"{timeline.with_timestamps}/{timeline.total_records} lines timestamped)"
    )
    if not timeline.windows:
        lines.append("  (no timestamps found)")
    for window in timeline.windows:
        lines.append(f"  {_fmt_ts(window.start)}  {window.total:>5} lines  {window.errors:>4} errors")
    lines.append("")

    if timeline.anomalies:
        lines.append(f"anomalies ({len(timeline.anomalies)})")
        for anomaly in timeline.anomalies:
            lines.append(f"  [{anomaly.kind}] {_fmt_ts(anomaly.window_start)}  {anomaly.detail}")
    else:
        lines.append("anomalies: none")
    return "\n".join(lines).rstrip() + "\n"


def render_markdown(data: ReportData) -> str:
    timeline = data.timeline
    lines = ["# logmine report", ""]
    if data.files:
        lines.append("- Files: " + ", ".join(f"`{_md_inline(name)}`" for name in data.files))
    lines.append(f"- Lines: {data.total_lines} ({data.blank_lines} blank)")
    lines.append(f"- Templates: {len(data.templates)}")
    if timeline.severity_counts:
        lines.append(f"- Error lines: {data.error_lines} ({data.error_share:.1%} of classified lines)")
    lines.append(f"- Timeline: {data.window_seconds}s windows, {len(timeline.windows)} with data")
    lines.append("")

    lines += ["## Severity", ""]
    if timeline.severity_counts:
        lines += ["| Severity | Lines |", "| --- | ---: |"]
        lines += [f"| {name} | {count} |" for name, count in timeline.severity_counts.items()]
    else:
        lines.append("No severity tokens found.")
    lines.append("")

    lines += [f"## Top templates ({len(data.top_templates)} of {len(data.templates)})", ""]
    if not data.top_templates:
        lines.append("No log lines.")
    for rank, cluster in enumerate(data.top_templates, 1):
        severity = f" `{cluster.top_severity}`" if cluster.top_severity else ""
        lines.append(f"{rank}. **{cluster.count}x**{severity} - `{_md_inline(cluster.template_str)}`")
        if cluster.sample:
            lines.append(f"   - e.g. `{_md_inline(_clip(cluster.sample))}`")
    lines.append("")

    lines += ["## Timeline", ""]
    if timeline.windows:
        lines += ["| Window start | Lines | Errors | Error rate |", "| --- | ---: | ---: | ---: |"]
        for window in timeline.windows:
            lines.append(f"| {_fmt_ts(window.start)} | {window.total} | {window.errors} | {window.error_rate:.1%} |")
    else:
        lines.append("No timestamps found.")
    lines.append("")

    lines += ["## Anomalies", ""]
    if timeline.anomalies:
        for anomaly in timeline.anomalies:
            lines.append(f"- **{anomaly.kind}** `{_fmt_ts(anomaly.window_start)}` - {anomaly.detail}")
    else:
        lines.append("No anomalies detected.")
    return "\n".join(lines).rstrip() + "\n"


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S")


def to_dict(data: ReportData) -> dict:
    timeline = data.timeline
    return {
        "files": list(data.files),
        "total_lines": data.total_lines,
        "blank_lines": data.blank_lines,
        "records": timeline.total_records,
        "templates": [
            {
                "id": cluster.cluster_id,
                "count": cluster.count,
                "template": cluster.template_str,
                "tokens": list(cluster.template),
                "severity": cluster.top_severity,
                "severities": dict(cluster.severities),
                "first_line_no": cluster.first_line_no,
                "sample": cluster.sample,
            }
            for cluster in data.templates
        ],
        "error_lines": data.error_lines,
        "timeline": {
            "window_seconds": data.window_seconds,
            "total_records": timeline.total_records,
            "with_timestamps": timeline.with_timestamps,
            "severity_counts": dict(timeline.severity_counts),
            "windows": [
                {
                    "start": _iso(window.start),
                    "total": window.total,
                    "errors": window.errors,
                    "error_rate": round(window.error_rate, 4),
                }
                for window in timeline.windows
            ],
            "anomalies": [
                {
                    "kind": anomaly.kind,
                    "window_start": _iso(anomaly.window_start),
                    "value": anomaly.value,
                    "baseline": anomaly.baseline,
                    "ratio": round(anomaly.ratio, 3),
                    "detail": anomaly.detail,
                }
                for anomaly in timeline.anomalies
            ],
        },
        "params": dict(data.params),
    }


def to_json(data: ReportData) -> str:
    return json.dumps(to_dict(data), indent=2, ensure_ascii=False) + "\n"
