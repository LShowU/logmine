"""logmine: log template mining and anomaly overview."""

from .analyze import (
    Anomaly,
    Timeline,
    WindowStats,
    analyze_timeline,
    bucket_windows,
    detect_error_spikes,
    detect_volume_spikes,
    severity_counts,
)
from .baseline import (
    BaselineComparison,
    TemplateDelta,
    compare_reports,
    comparison_to_dict,
    load_baseline,
    render_comparison_markdown,
    render_comparison_text,
    save_baseline,
)
from .drain import DrainMiner, LogCluster, mask_line, mask_token
from .parser import LogRecord, parse_record, parse_record_lines, parse_timestamp, starts_record
from .pipeline import build_report, read_files
from .report import ReportData, render_markdown, render_text, to_dict, to_json

__version__ = "0.1.0"

__all__ = [
    "Anomaly",
    "BaselineComparison",
    "DrainMiner",
    "LogCluster",
    "LogRecord",
    "ReportData",
    "Timeline",
    "WindowStats",
    "__version__",
    "analyze_timeline",
    "bucket_windows",
    "build_report",
    "detect_error_spikes",
    "detect_volume_spikes",
    "mask_line",
    "mask_token",
    "parse_record",
    "parse_record_lines",
    "parse_timestamp",
    "compare_reports",
    "comparison_to_dict",
    "load_baseline",
    "render_comparison_markdown",
    "render_comparison_text",
    "save_baseline",
    "starts_record",
    "TemplateDelta",
    "read_files",
    "render_markdown",
    "render_text",
    "severity_counts",
    "to_dict",
    "to_json",
]
