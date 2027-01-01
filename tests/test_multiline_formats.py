"""Multiline records, extra timestamp formats and baseline comparison."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from logmine.baseline import (
    compare_reports,
    comparison_to_dict,
    load_baseline,
    render_comparison_markdown,
    render_comparison_text,
    save_baseline,
)
from logmine.cli import main as cli_main
from logmine.parser import parse_record, parse_record_lines, starts_record
from logmine.pipeline import build_report
from logmine.report import to_dict


class MultilineTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_continuation_lines_are_folded(self):
        lines = [
            "2026-12-31 10:00:01 ERROR payment failed",
            "java.lang.IllegalStateException: boom",
            "\tat com.acme.Pay.process(Pay.java:42)",
            "2026-12-31 10:00:02 INFO recovered",
        ]
        single = build_report(lines, top_n=10)
        folded = build_report(lines, top_n=10, multiline=True)
        self.assertEqual(len(single.templates), 4)
        self.assertEqual(len(folded.templates), 2)
        self.assertEqual(folded.timeline.total_records, 2)
        self.assertEqual(folded.templates[0].count, 1)
        self.assertTrue(any("IllegalStateException" in t.template_str for t in folded.templates))

    def test_starts_record_detection(self):
        self.assertTrue(starts_record("2026-12-31 10:00:01 INFO x"))
        self.assertTrue(starts_record("[2026-12-31 10:00:01] ERROR x"))
        self.assertTrue(starts_record("ERROR disk full"))
        self.assertTrue(starts_record('{"level": "INFO", "msg": "x"}'))
        self.assertFalse(starts_record("\tat com.acme.App.main(App.java:10)"))
        self.assertFalse(starts_record("    caused by: timeout"))
        self.assertFalse(starts_record("   "))

    def test_parse_record_lines_keeps_header_metadata(self):
        record = parse_record_lines(["2026-12-31 10:00:01 WARN slow query", "  took 1820ms"], line_no=4)
        self.assertEqual(record.severity, "WARNING")
        self.assertEqual(record.timestamp, datetime(2026, 12, 31, 10, 0, 1))
        self.assertIn("slow query", record.message)
        self.assertIn("took 1820ms", record.message)

    def test_cli_multiline_flag(self):
        log = self.dir / "app.log"
        log.write_text(
            "2026-12-31 10:00:01 ERROR boom\n\tat a.b(A.java:1)\n2026-12-31 10:00:02 INFO ok\n",
            encoding="utf-8",
        )
        out = self.dir / "report.json"
        self.assertEqual(cli_main([str(log), "--multiline", "--format", "json", "-o", str(out)]), 0)
        payload = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(payload["timeline"]["total_records"], 2)


class TimestampFormatsTest(unittest.TestCase):
    def test_us_slash_format(self):
        record = parse_record("12/31/2026 10:00:01 ERROR disk full")
        self.assertEqual(record.timestamp, datetime(2026, 12, 31, 10, 0, 1))
        self.assertEqual(record.severity, "ERROR")

    def test_syslog_format_uses_default_year(self):
        record = parse_record("Dec 31 10:00:01 host app[7]: boom", default_year=2026)
        self.assertEqual(record.timestamp, datetime(2026, 12, 31, 10, 0, 1))

    def test_epoch_seconds_in_plain_text(self):
        record = parse_record("1798701601 INFO hello")
        self.assertEqual(record.timestamp, datetime.fromtimestamp(1798701601, tz=timezone.utc).replace(tzinfo=None))
        self.assertEqual(record.severity, "INFO")

    def test_epoch_millis_in_plain_text(self):
        record = parse_record("1798701601500 WARN hello")
        expected = datetime.fromtimestamp(1798701601.5, tz=timezone.utc).replace(tzinfo=None)
        self.assertEqual(record.timestamp, expected)

    def test_out_of_range_epoch_is_not_a_timestamp(self):
        record = parse_record("123 INFO hello")
        self.assertIsNone(record.timestamp)
        self.assertEqual(record.severity, "INFO")
        self.assertIn("123", record.message)

    def test_build_report_mixes_formats(self):
        lines = [
            "12/31/2026 10:00:01 INFO us format",
            "Dec 31 10:00:02 host app: syslog format",
            "1798701603 INFO epoch format",
        ]
        report = build_report(lines)
        self.assertEqual(report.timeline.with_timestamps, 3)


class BaselineTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def report(self, lines):
        return build_report(lines, files=["app.log"], top_n=10)

    def test_round_trip(self):
        path = self.dir / "baseline.json"
        save_baseline(self.report(["2026-12-31 10:00:01 INFO a", "2026-12-31 10:00:02 INFO b"]), path)
        loaded = load_baseline(path)
        self.assertEqual(loaded["schema_version"], 1)
        self.assertEqual(loaded["report"]["total_lines"], 2)

    def test_new_and_gone_templates(self):
        path = self.dir / "baseline.json"
        save_baseline(self.report(["2026-12-31 10:00:01 INFO login ok", "2026-12-31 10:00:02 INFO logout ok"]), path)
        comparison = compare_reports(
            self.report(["2026-12-31 10:00:01 INFO login ok", "2026-12-31 10:00:02 ERROR disk full"]),
            load_baseline(path),
        )
        self.assertEqual([item.template for item in comparison.new_templates], ["disk full"])
        self.assertEqual([item.template for item in comparison.gone_templates], ["logout ok"])
        self.assertTrue(comparison.has_changes)

    def test_count_change_is_reported(self):
        path = self.dir / "baseline.json"
        save_baseline(self.report(["2026-12-31 10:00:01 INFO login ok"]), path)
        comparison = compare_reports(
            self.report(
                [
                    "2026-12-31 10:00:01 INFO login ok",
                    "2026-12-31 10:00:02 INFO login ok",
                    "2026-12-31 10:00:03 INFO login ok",
                ]
            ),
            load_baseline(path),
        )
        self.assertEqual(len(comparison.changed_templates), 1)
        self.assertEqual(comparison.changed_templates[0].delta, 2)
        self.assertEqual(comparison.changed_templates[0].previous, 1)
        self.assertEqual(comparison.changed_templates[0].count, 3)

    def test_anomaly_windows_are_compared(self):
        path = self.dir / "baseline.json"
        save_baseline(self.report(["2026-12-31 10:00:01 INFO quiet"]), path)
        noisy = [
            f"2026-12-31 10:0{minute}:0{index} ERROR job {index} failed"
            for minute in range(4)
            for index in range(2)
        ] + ["2026-12-31 10:04:01 ERROR a", "2026-12-31 10:04:02 ERROR b", "2026-12-31 10:04:03 ERROR c", "2026-12-31 10:04:04 ERROR d"]
        comparison = compare_reports(self.report(noisy), load_baseline(path))
        self.assertTrue(comparison.new_anomalies)
        self.assertTrue(all(kind == "error_spike" for kind, _ in comparison.new_anomalies))

    def test_no_changes(self):
        path = self.dir / "baseline.json"
        report = self.report(["2026-12-31 10:00:01 INFO login ok"])
        save_baseline(report, path)
        comparison = compare_reports(report, load_baseline(path))
        self.assertFalse(comparison.has_changes)
        self.assertIn("no template or anomaly changes", render_comparison_text(comparison))
        self.assertIn("No template or anomaly changes.", render_comparison_markdown(comparison))

    def test_cli_compare_and_save(self):
        log = self.dir / "app.log"
        log.write_text("2026-12-31 10:00:01 INFO login ok\n", encoding="utf-8")
        baseline = self.dir / "baseline.json"
        self.assertEqual(cli_main([str(log), "--save-baseline", str(baseline), "-o", str(self.dir / "r1.txt")]), 0)
        log.write_text("2026-12-31 10:00:01 INFO login ok\n2026-12-31 10:00:02 ERROR disk full\n", encoding="utf-8")
        out = self.dir / "r2.json"
        self.assertEqual(
            cli_main([str(log), "--compare-baseline", str(baseline), "--format", "json", "-o", str(out)]), 0
        )
        payload = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(payload["comparison"]["new_templates"][0]["template"], "disk full")
        self.assertEqual(payload["comparison"]["total_lines_delta"], 1)

    def test_cli_rejects_bad_baseline(self):
        log = self.dir / "app.log"
        log.write_text("2026-12-31 10:00:01 INFO login ok\n", encoding="utf-8")
        bad = self.dir / "bad.json"
        bad.write_text("{ not json", encoding="utf-8")
        self.assertEqual(cli_main([str(log), "--compare-baseline", str(bad)]), 2)

    def test_comparison_dict_shape(self):
        path = self.dir / "baseline.json"
        report = self.report(["2026-12-31 10:00:01 INFO login ok"])
        save_baseline(report, path)
        payload = comparison_to_dict(compare_reports(report, load_baseline(path)))
        self.assertEqual(payload["new_templates"], [])
        self.assertEqual(payload["gone_templates"], [])
        self.assertEqual(payload["changed_templates"], [])
        self.assertEqual(payload["new_anomalies"], [])
        self.assertEqual(payload["gone_anomalies"], [])


if __name__ == "__main__":
    unittest.main()
