"""Command line entry point for logmine."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .baseline import (
    compare_reports,
    comparison_to_dict,
    load_baseline,
    render_comparison_markdown,
    render_comparison_text,
    save_baseline,
)
from .pipeline import build_report, read_files
from .report import render_markdown, render_text, to_dict, to_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logmine",
        description="Mine recurring log templates (Drain), summarise severities and flag anomalous time windows.",
        epilog="examples:\n"
        "  logmine app.log\n"
        "  logmine app.log worker.log --window 300 --top 5 --format markdown\n"
        "  logmine events.jsonl --json-field msg --format json -o report.json\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("files", nargs="+", metavar="FILE", help="log file(s) to analyse (plain text or JSON lines)")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text", help="report format (default: text)")
    parser.add_argument("--top", type=int, default=10, metavar="N", help="how many templates to show (default: 10)")
    parser.add_argument("--window", type=int, default=60, metavar="SECONDS", help="timeline window size in seconds (default: 60)")
    parser.add_argument("--depth", type=int, default=4, metavar="N", help="Drain prefix-tree depth (default: 4)")
    parser.add_argument("--threshold", type=float, default=0.5, metavar="F", help="Drain similarity threshold in (0, 1] (default: 0.5)")
    parser.add_argument("--max-children", type=int, default=100, metavar="N", help="Drain max children per tree node (default: 100)")
    parser.add_argument("--json-field", metavar="NAME", help="for JSON lines: message field to mine (default: message/msg/text/line/event)")
    parser.add_argument("--spike-factor", type=float, default=3.0, metavar="F", help="volume spike factor over the median window (default: 3.0)")
    parser.add_argument("--min-count", type=int, default=3, metavar="N", help="minimum lines in a window to report a volume spike (default: 3)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")
    parser.add_argument(
        "--multiline",
        action="store_true",
        help="treat lines without a leading timestamp/severity as continuation of the previous record (stack traces)",
    )
    parser.add_argument("--save-baseline", metavar="FILE", help="save this run as a JSON baseline to FILE")
    parser.add_argument("--compare-baseline", metavar="FILE", help="compare this run against a saved baseline FILE")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        lines, names = read_files(args.files)
    except OSError as exc:
        print(f"logmine: cannot read {getattr(exc, 'filename', '') or 'input'}: {exc.strerror or exc}", file=sys.stderr)
        return 2

    try:
        report = build_report(
            lines,
            files=names,
            json_field=args.json_field,
            window_seconds=args.window,
            depth=args.depth,
            sim_threshold=args.threshold,
            max_children=args.max_children,
            top_n=args.top,
            spike_factor=args.spike_factor,
            min_count=args.min_count,
            multiline=args.multiline,
        )
    except ValueError as exc:
        print(f"logmine: {exc}", file=sys.stderr)
        return 2

    comparison = None
    if args.compare_baseline:
        try:
            baseline = load_baseline(args.compare_baseline)
        except (OSError, ValueError) as exc:
            print(f"logmine: {exc}", file=sys.stderr)
            return 2
        comparison = compare_reports(report, baseline)

    if args.save_baseline:
        try:
            save_baseline(report, args.save_baseline)
        except OSError as exc:
            print(f"logmine: cannot write baseline {args.save_baseline}: {exc}", file=sys.stderr)
            return 2

    if args.format == "json":
        payload = to_dict(report)
        if comparison is not None:
            payload["comparison"] = comparison_to_dict(comparison)
        text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        text = render_markdown(report)
        if comparison is not None:
            text += "\n" + render_comparison_markdown(comparison)
    else:
        text = render_text(report)
        if comparison is not None:
            text += "\n" + render_comparison_text(comparison)

    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        print(
            f"logmine: {report.total_lines} lines, {len(report.templates)} templates, "
            f"{len(report.timeline.anomalies)} anomalies -> {args.output}",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(text)
    return 0
