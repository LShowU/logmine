"""Save a report as a baseline and compare a later run against it."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .report import ReportData, to_dict

SCHEMA_VERSION = 1


@dataclass
class TemplateDelta:
    template: str
    count: int
    previous: int
    delta: int
    severity: str | None
    status: str  # "new" | "gone" | "changed"


@dataclass
class BaselineComparison:
    baseline_files: list[str]
    total_lines_delta: int
    error_lines_delta: int
    new_templates: list[TemplateDelta] = field(default_factory=list)
    gone_templates: list[TemplateDelta] = field(default_factory=list)
    changed_templates: list[TemplateDelta] = field(default_factory=list)
    new_anomalies: list[tuple[str, str]] = field(default_factory=list)
    gone_anomalies: list[tuple[str, str]] = field(default_factory=list)

    @property
    def unchanged_count(self) -> int:
        return len(self.changed_templates)

    @property
    def has_changes(self) -> bool:
        return bool(
            self.new_templates
            or self.gone_templates
            or self.changed_templates
            or self.new_anomalies
            or self.gone_anomalies
        )


def _template_key(entry: dict) -> str:
    return entry.get("template", "")


def _anomaly_key(entry: dict) -> tuple[str, str]:
    return (entry.get("kind", ""), entry.get("window_start", ""))


def save_baseline(report: ReportData, path: str | Path) -> Path:
    """Write ``report`` to ``path`` as JSON and return the path."""
    target = Path(path)
    payload = {"schema_version": SCHEMA_VERSION, "report": to_dict(report)}
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return target


def load_baseline(path: str | Path) -> dict:
    """Load a baseline written by :func:`save_baseline`.

    Raises ``ValueError`` for malformed input so the CLI can report a clean
    error instead of a traceback.
    """
    text = Path(path).read_text(encoding="utf-8")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"baseline {path} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or "report" not in payload:
        raise ValueError(f"baseline {path} is missing the 'report' object")
    version = payload.get("schema_version", 1)
    if version != SCHEMA_VERSION:
        raise ValueError(f"unsupported baseline schema_version {version!r} in {path}")
    report = payload["report"]
    if not isinstance(report, dict) or "templates" not in report:
        raise ValueError(f"baseline {path} has a malformed 'report' object")
    return payload


def compare_reports(report: ReportData, baseline: dict) -> BaselineComparison:
    """Compare the current report against a loaded baseline."""
    current = to_dict(report)
    previous = baseline["report"]

    previous_templates = {_template_key(entry): entry for entry in previous.get("templates", [])}
    current_templates = {_template_key(entry): entry for entry in current.get("templates", [])}

    comparison = BaselineComparison(
        baseline_files=list(previous.get("files", [])),
        total_lines_delta=int(current.get("total_lines", 0)) - int(previous.get("total_lines", 0)),
        error_lines_delta=int(current.get("error_lines", 0)) - int(previous.get("error_lines", 0)),
    )

    for key, entry in current_templates.items():
        old = previous_templates.get(key)
        if old is None:
            comparison.new_templates.append(
                TemplateDelta(key, int(entry.get("count", 0)), 0, int(entry.get("count", 0)), entry.get("severity"), "new")
            )
            continue
        old_count = int(old.get("count", 0))
        new_count = int(entry.get("count", 0))
        if old_count != new_count:
            comparison.changed_templates.append(
                TemplateDelta(key, new_count, old_count, new_count - old_count, entry.get("severity"), "changed")
            )

    for key, old in previous_templates.items():
        if key not in current_templates:
            comparison.gone_templates.append(
                TemplateDelta(key, 0, int(old.get("count", 0)), -int(old.get("count", 0)), old.get("severity"), "gone")
            )

    comparison.changed_templates.sort(key=lambda item: (-abs(item.delta), item.template))
    comparison.new_templates.sort(key=lambda item: (-item.count, item.template))
    comparison.gone_templates.sort(key=lambda item: (-item.previous, item.template))

    previous_anomalies = {_anomaly_key(entry) for entry in previous.get("timeline", {}).get("anomalies", [])}
    current_anomalies = {_anomaly_key(entry) for entry in current.get("timeline", {}).get("anomalies", [])}
    comparison.new_anomalies = sorted(current_anomalies - previous_anomalies)
    comparison.gone_anomalies = sorted(previous_anomalies - current_anomalies)
    return comparison


def comparison_to_dict(comparison: BaselineComparison) -> dict:
    return {
        "baseline_files": list(comparison.baseline_files),
        "total_lines_delta": comparison.total_lines_delta,
        "error_lines_delta": comparison.error_lines_delta,
        "new_templates": [
            {"template": item.template, "count": item.count, "severity": item.severity} for item in comparison.new_templates
        ],
        "gone_templates": [
            {"template": item.template, "previous": item.previous, "severity": item.severity}
            for item in comparison.gone_templates
        ],
        "changed_templates": [
            {
                "template": item.template,
                "previous": item.previous,
                "count": item.count,
                "delta": item.delta,
                "severity": item.severity,
            }
            for item in comparison.changed_templates
        ],
        "new_anomalies": [{"kind": kind, "window_start": start} for kind, start in comparison.new_anomalies],
        "gone_anomalies": [{"kind": kind, "window_start": start} for kind, start in comparison.gone_anomalies],
    }


def render_comparison_text(comparison: BaselineComparison) -> str:
    lines = [
        f"baseline: {', '.join(comparison.baseline_files) if comparison.baseline_files else '(unknown)'}",
        f"lines: {comparison.total_lines_delta:+d}, error lines: {comparison.error_lines_delta:+d}",
    ]
    if comparison.new_templates:
        lines.append(f"new templates ({len(comparison.new_templates)})")
        for item in comparison.new_templates:
            lines.append(f"  +{item.count:>5}x  {item.template}")
    if comparison.gone_templates:
        lines.append(f"gone templates ({len(comparison.gone_templates)})")
        for item in comparison.gone_templates:
            lines.append(f"  -{item.previous:>5}x  {item.template}")
    if comparison.changed_templates:
        lines.append(f"changed templates ({len(comparison.changed_templates)})")
        for item in comparison.changed_templates:
            lines.append(f"  {item.delta:+6d}x  {item.template}  ({item.previous} -> {item.count})")
    if comparison.new_anomalies:
        lines.append("new anomalies")
        for kind, start in comparison.new_anomalies:
            lines.append(f"  + [{kind}] {start}")
    if comparison.gone_anomalies:
        lines.append("gone anomalies")
        for kind, start in comparison.gone_anomalies:
            lines.append(f"  - [{kind}] {start}")
    if not comparison.has_changes:
        lines.append("no template or anomaly changes")
    return "\n".join(lines).rstrip() + "\n"


def render_comparison_markdown(comparison: BaselineComparison) -> str:
    lines = ["## Baseline comparison", ""]
    if comparison.baseline_files:
        lines.append("- Baseline files: " + ", ".join(f"`{name}`" for name in comparison.baseline_files))
    lines.append(f"- Lines: {comparison.total_lines_delta:+d}, error lines: {comparison.error_lines_delta:+d}")
    lines.append("")
    if comparison.new_templates:
        lines += ["### New templates", ""]
        for item in comparison.new_templates:
            severity = f" `{item.severity}`" if item.severity else ""
            lines.append(f"- **+{item.count}x**{severity} - `{item.template}`")
        lines.append("")
    if comparison.gone_templates:
        lines += ["### Gone templates", ""]
        for item in comparison.gone_templates:
            lines.append(f"- **-{item.previous}x** - `{item.template}`")
        lines.append("")
    if comparison.changed_templates:
        lines += ["### Changed templates", ""]
        for item in comparison.changed_templates:
            lines.append(f"- **{item.delta:+d}x** - `{item.template}` ({item.previous} -> {item.count})")
        lines.append("")
    if comparison.new_anomalies:
        lines += ["### New anomalies", ""]
        for kind, start in comparison.new_anomalies:
            lines.append(f"- `{kind}` `{start}`")
        lines.append("")
    if comparison.gone_anomalies:
        lines += ["### Gone anomalies", ""]
        for kind, start in comparison.gone_anomalies:
            lines.append(f"- `{kind}` `{start}`")
        lines.append("")
    if not comparison.has_changes:
        lines.append("No template or anomaly changes.")
    return "\n".join(lines).rstrip() + "\n"
