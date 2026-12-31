"""End-to-end CLI tests for logmine."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class LogmineCliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def run_cli(self, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            [sys.executable, "-m", "logmine", *args],
            cwd=cwd or self.dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )

    def test_example_log_json(self):
        res = self.run_cli("examples/sample.log", "--format", "json", cwd=PROJECT_ROOT)
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["total_lines"], 81)
        self.assertEqual(data["records"], 81)
        self.assertEqual(len(data["templates"]), 9)
        self.assertEqual(data["templates"][0]["count"], 20)
        self.assertEqual(data["templates"][0]["template"], "GET /api/orders/<*> returned <*> in <*>ms")
        self.assertEqual(data["error_lines"], 19)
        timeline = data["timeline"]
        self.assertEqual(timeline["severity_counts"], {"ERROR": 19, "INFO": 52, "WARNING": 10})
        self.assertEqual([w["total"] for w in timeline["windows"]], [12, 8, 8, 9, 28, 8, 8])
        self.assertEqual([w["errors"] for w in timeline["windows"]], [1, 1, 0, 2, 14, 0, 1])
        self.assertEqual([a["kind"] for a in timeline["anomalies"]], ["error_spike", "volume_spike"])
        self.assertEqual({a["window_start"] for a in timeline["anomalies"]}, {"2026-12-31T10:04:00"})

    def test_example_log_text(self):
        res = self.run_cli("examples/sample.log", cwd=PROJECT_ROOT)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("logmine: 1 file(s), 81 lines, 9 templates", res.stdout)
        self.assertIn("input: examples/sample.log", res.stdout)
        self.assertIn("top templates (9 of 9)", res.stdout)
        self.assertIn("anomalies (2)", res.stdout)
        self.assertIn("[error_spike] 2026-12-31 10:04:00", res.stdout)
        self.assertIn("[volume_spike] 2026-12-31 10:04:00", res.stdout)

    def test_top_limits_text_but_not_json(self):
        text = self.run_cli("examples/sample.log", "--top", "3", cwd=PROJECT_ROOT)
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn("top templates (3 of 9)", text.stdout)
        self.assertNotIn("health check ok", text.stdout)
        data = json.loads(self.run_cli("examples/sample.log", "--top", "3", "--format", "json", cwd=PROJECT_ROOT).stdout)
        self.assertEqual(len(data["templates"]), 9)

    def test_markdown_report_and_output_file(self):
        res = self.run_cli("examples/sample.log", "--format", "markdown", cwd=PROJECT_ROOT)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(res.stdout.startswith("# logmine report\n"))
        self.assertIn("## Anomalies", res.stdout)
        self.assertIn("**volume_spike** `2026-12-31 10:04:00`", res.stdout)

        out = self.dir / "report.md"
        res = self.run_cli("examples/sample.log", "--format", "markdown", "-o", str(out), cwd=PROJECT_ROOT)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "")
        self.assertTrue(out.is_file())
        self.assertIn("# logmine report", out.read_text(encoding="utf-8"))
        self.assertIn("2 anomalies", res.stderr)

    def test_custom_window_changes_timeline_and_anomalies(self):
        res = self.run_cli("examples/sample.log", "--window", "300", "--format", "json", cwd=PROJECT_ROOT)
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        windows = data["timeline"]["windows"]
        self.assertEqual(len(windows), 2)
        self.assertEqual([(w["start"], w["total"], w["errors"]) for w in windows], [
            ("2026-12-31T10:00:00", 65, 18),
            ("2026-12-31T10:05:00", 16, 1),
        ])
        self.assertEqual(data["timeline"]["anomalies"], [])  # anomalies need at least three windows

    def test_json_lines_input(self):
        path = self.dir / "events.jsonl"
        path.write_text(
            '{"time": "2026-12-31 10:00:01", "level": "ERROR", "msg": "disk full on node 3"}\n'
            '{"time": "2026-12-31 10:00:02", "level": "ERROR", "msg": "disk full on node 7"}\n',
            encoding="utf-8",
        )
        res = self.run_cli("events.jsonl", "--json-field", "msg", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["templates"][0]["template"], "disk full on node <*>")
        self.assertEqual(data["templates"][0]["count"], 2)
        self.assertEqual(data["error_lines"], 2)
        self.assertEqual(data["timeline"]["windows"][0]["total"], 2)
        self.assertEqual(data["timeline"]["windows"][0]["errors"], 2)

    def test_multiple_files(self):
        first = self.dir / "a.log"
        second = self.dir / "b.log"
        first.write_text("2026-12-31 10:00:01 INFO user 1 logged in\n", encoding="utf-8")
        second.write_text("2026-12-31 10:00:02 INFO user 2 logged in\n", encoding="utf-8")
        res = self.run_cli("a.log", "b.log", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["files"], ["a.log", "b.log"])
        self.assertEqual(data["templates"][0]["count"], 2)
        self.assertEqual(data["total_lines"], 2)

    def test_empty_file(self):
        (self.dir / "empty.log").write_text("", encoding="utf-8")
        res = self.run_cli("empty.log", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual((data["total_lines"], data["templates"], data["timeline"]["anomalies"]), (0, [], []))
        text = self.run_cli("empty.log")
        self.assertEqual(text.returncode, 0)
        self.assertIn("(no lines)", text.stdout)

    def test_missing_file_exits_with_two(self):
        res = self.run_cli("does-not-exist.log")
        self.assertEqual(res.returncode, 2)
        self.assertIn("logmine: cannot read", res.stderr)

    def test_invalid_window_exits_with_two(self):
        res = self.run_cli("examples/sample.log", "--window", "0", cwd=PROJECT_ROOT)
        self.assertEqual(res.returncode, 2)
        self.assertIn("window must be a positive", res.stderr)


if __name__ == "__main__":
    unittest.main()
