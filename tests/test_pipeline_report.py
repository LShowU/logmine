import json
import tempfile
import unittest
from pathlib import Path

from logmine.pipeline import build_report, read_files
from logmine.report import render_markdown, render_text, to_dict, to_json

LINES = [
    "2026-12-31 10:00:01 INFO user 1 logged in from 10.0.0.1",
    "2026-12-31 10:00:10 INFO user 2 logged in from 10.0.0.2",
    "2026-12-31 10:00:20 ERROR payment failed for order 77: timeout",
    "",
    "plain message without metadata",
    "2026-12-31 10:05:00 INFO user 3 logged in from 10.0.0.3",
]


def spike_lines() -> list[str]:
    lines = []
    for minute, total, errors in [(0, 2, 0), (1, 2, 0), (2, 2, 0), (3, 2, 0), (4, 8, 4), (5, 2, 0)]:
        for index in range(total):
            severity = "ERROR" if index < errors else "INFO"
            lines.append(f"2026-12-31 10:{minute:02d}:{index + 1:02d} {severity} job {100 + index} finished step {index}")
    return lines


class BuildReportTest(unittest.TestCase):
    def test_basic_inventory(self):
        data = build_report(LINES, files=["x.log"], top_n=2)
        self.assertEqual(data.files, ["x.log"])
        self.assertEqual(data.total_lines, 6)
        self.assertEqual(data.blank_lines, 1)
        self.assertEqual(data.timeline.total_records, 5)
        self.assertEqual(len(data.templates), 3)
        self.assertEqual(len(data.top_templates), 2)
        top = data.top_templates[0]
        self.assertEqual((top.count, top.template_str, top.top_severity), (3, "user <*> logged in from <*>", "INFO"))
        self.assertEqual(data.timeline.severity_counts, {"ERROR": 1, "INFO": 3})
        self.assertEqual(data.error_lines, 1)
        self.assertAlmostEqual(data.error_share, 0.25)
        self.assertEqual([(w.total, w.errors) for w in data.timeline.windows], [(3, 1), (1, 0)])
        self.assertEqual(data.timeline.anomalies, [])

    def test_template_ordering(self):
        data = build_report(LINES, files=["x.log"], top_n=10)
        self.assertEqual(
            [cluster.template_str for cluster in data.templates],
            [
                "user <*> logged in from <*>",
                "payment failed for order <*>: timeout",
                "plain message without metadata",
            ],
        )
        self.assertEqual([cluster.count for cluster in data.templates], [3, 1, 1])

    def test_json_lines_and_custom_field(self):
        lines = [
            '{"time": "2026-12-31 10:00:01", "level": "ERROR", "msg": "disk full on node 3"}',
            '{"time": "2026-12-31 10:00:02", "level": "ERROR", "msg": "disk full on node 7"}',
        ]
        data = build_report(lines, json_field="msg", top_n=5)
        self.assertEqual(len(data.templates), 1)
        self.assertEqual(data.templates[0].template_str, "disk full on node <*>")
        self.assertEqual(data.templates[0].count, 2)
        self.assertEqual(data.timeline.severity_counts, {"ERROR": 2})
        self.assertEqual(data.timeline.with_timestamps, 2)
        self.assertEqual(data.timeline.windows[0].errors, 2)

    def test_anomalies_are_detected(self):
        data = build_report(spike_lines(), files=["spike.log"])
        kinds = [anomaly.kind for anomaly in data.timeline.anomalies]
        self.assertEqual(kinds, ["error_spike", "volume_spike"])
        self.assertTrue(all(a.window_start.strftime("%H:%M") == "10:04" for a in data.timeline.anomalies))

    def test_invalid_parameters(self):
        for kwargs, fragment in (
            ({"window_seconds": 0}, "window"),
            ({"top_n": 0}, "top"),
            ({"depth": 0}, "depth"),
            ({"sim_threshold": 0.0}, "sim_threshold"),
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError) as ctx:
                    build_report(LINES, **kwargs)
                self.assertIn(fragment, str(ctx.exception))

    def test_empty_input(self):
        data = build_report([], top_n=5)
        self.assertEqual((data.total_lines, data.blank_lines, data.templates, data.timeline.windows), (0, 0, [], []))


class RenderTextTest(unittest.TestCase):
    def test_basic_sections(self):
        text = render_text(build_report(LINES, files=["x.log"], top_n=2))
        self.assertIn("logmine: 1 file(s), 6 lines, 3 templates", text)
        self.assertIn("input: x.log", text)
        self.assertIn("severity: ERROR 1, INFO 3", text)
        self.assertIn("error lines: 1 (25.0% of classified lines)", text)
        self.assertIn("top templates (2 of 3)", text)
        self.assertIn("1.     3x  INFO  user <*> logged in from <*>", text)
        self.assertIn("e.g. user 1 logged in from 10.0.0.1", text)
        self.assertIn("payment failed for order <*>: timeout", text)
        self.assertNotIn("plain message without metadata\n", text.split("top templates")[1].split("timeline")[0])  # top 2 only
        self.assertIn("timeline (60s windows, 2 with data, 4/5 lines timestamped)", text)
        self.assertIn("2026-12-31 10:00:00      3 lines     1 errors", text)
        self.assertIn("anomalies: none", text)

    def test_anomalies_and_missing_metadata(self):
        text = render_text(build_report(spike_lines(), files=["spike.log"]))
        self.assertIn("anomalies (2)", text)
        self.assertIn("[error_spike] 2026-12-31 10:04:00", text)
        self.assertIn("[volume_spike] 2026-12-31 10:04:00", text)
        self.assertIn("8 lines vs median 2 in other windows (4.0x)", text)

        no_ts = render_text(build_report(["just text without metadata"]))
        self.assertIn("severity: no severity tokens found", no_ts)
        self.assertIn("(no timestamps found)", no_ts)
        self.assertIn("(no lines)", render_text(build_report([])))

    def test_long_samples_are_clipped(self):
        long_line = "2026-12-31 10:00:01 INFO " + "word " * 80
        text = render_text(build_report([long_line]))
        sample_line = next(line for line in text.splitlines() if "e.g." in line)
        self.assertTrue(sample_line.rstrip().endswith("..."))
        self.assertLess(len(sample_line), 180)


class RenderMarkdownTest(unittest.TestCase):
    def test_structure(self):
        md = render_markdown(build_report(LINES, files=["x.log"], top_n=2))
        self.assertTrue(md.startswith("# logmine report\n"))
        self.assertIn("- Files: `x.log`", md)
        self.assertIn("- Lines: 6 (1 blank)", md)
        self.assertIn("- Templates: 3", md)
        self.assertIn("- Error lines: 1 (25.0% of classified lines)", md)
        self.assertIn("## Severity", md)
        self.assertIn("| ERROR | 1 |", md)
        self.assertIn("| INFO | 3 |", md)
        self.assertIn("## Top templates (2 of 3)", md)
        self.assertIn("1. **3x** `INFO` - `user <*> logged in from <*>`", md)
        self.assertIn("   - e.g. `user 1 logged in from 10.0.0.1`", md)
        self.assertIn("## Timeline", md)
        self.assertIn("| 2026-12-31 10:00:00 | 3 | 1 | 33.3% |", md)
        self.assertIn("## Anomalies", md)
        self.assertIn("No anomalies detected.", md)
        self.assertNotIn("plain message without metadata", md)

    def test_anomalies_and_empty_sections(self):
        md = render_markdown(build_report(spike_lines(), files=["spike.log"]))
        self.assertIn("- **error_spike** `2026-12-31 10:04:00` - 4 errors", md)
        self.assertIn("- **volume_spike** `2026-12-31 10:04:00` - 8 lines", md)

        empty = render_markdown(build_report([]))
        self.assertIn("No severity tokens found.", empty)
        self.assertIn("No log lines.", empty)
        self.assertIn("No timestamps found.", empty)
        self.assertNotIn("- Files:", empty)

    def test_backticks_in_templates_are_neutralised(self):
        md = render_markdown(build_report(["2026-12-31 10:00:01 ERROR bad `token` in message"]))
        self.assertIn("`bad 'token' in message`", md)
        self.assertNotIn("`bad `token`", md)


class JsonOutputTest(unittest.TestCase):
    def test_to_dict_and_json(self):
        data = build_report(LINES, files=["x.log"], top_n=2)
        payload = to_dict(data)
        self.assertEqual(payload["files"], ["x.log"])
        self.assertEqual(payload["total_lines"], 6)
        self.assertEqual(payload["blank_lines"], 1)
        self.assertEqual(payload["records"], 5)
        self.assertEqual(payload["error_lines"], 1)
        self.assertEqual(len(payload["templates"]), 3)
        first = payload["templates"][0]
        self.assertEqual(first["id"], 1)
        self.assertEqual(first["count"], 3)
        self.assertEqual(first["template"], "user <*> logged in from <*>")
        self.assertEqual(first["tokens"], ["user", "<*>", "logged", "in", "from", "<*>"])
        self.assertEqual(first["severity"], "INFO")
        self.assertEqual(first["severities"], {"INFO": 3})
        self.assertEqual(first["first_line_no"], 1)
        self.assertEqual(first["sample"], "user 1 logged in from 10.0.0.1")
        timeline = payload["timeline"]
        self.assertEqual(timeline["window_seconds"], 60)
        self.assertEqual(timeline["total_records"], 5)
        self.assertEqual(timeline["with_timestamps"], 4)
        self.assertEqual(timeline["severity_counts"], {"ERROR": 1, "INFO": 3})
        self.assertEqual(timeline["windows"][0], {"start": "2026-12-31T10:00:00", "total": 3, "errors": 1, "error_rate": 0.3333})
        self.assertEqual(timeline["anomalies"], [])
        self.assertEqual(payload["params"]["depth"], 4)
        self.assertEqual(payload["params"]["sim_threshold"], 0.5)
        self.assertEqual(json.loads(to_json(data)), payload)

    def test_anomalies_in_json(self):
        payload = to_dict(build_report(spike_lines()))
        anomalies = payload["timeline"]["anomalies"]
        self.assertEqual([a["kind"] for a in anomalies], ["error_spike", "volume_spike"])
        self.assertEqual([a["window_start"] for a in anomalies], ["2026-12-31T10:04:00", "2026-12-31T10:04:00"])
        self.assertEqual(anomalies[0]["value"], 4.0)
        self.assertEqual(anomalies[1]["value"], 8.0)
        self.assertEqual(anomalies[1]["baseline"], 2.0)
        self.assertEqual(anomalies[1]["ratio"], 4.0)
        self.assertIn("8 lines vs median 2", anomalies[1]["detail"])


class ReadFilesTest(unittest.TestCase):
    def test_reads_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.log"
            second = Path(tmp) / "b.log"
            first.write_text("line one\n\nline two\n", encoding="utf-8")
            second.write_text("line three", encoding="utf-8")
            lines, names = read_files([first, second])
            self.assertEqual(lines, ["line one\n", "\n", "line two\n", "line three"])
            self.assertEqual(names, [str(first), str(second)])

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            read_files(["definitely/missing.log"])


if __name__ == "__main__":
    unittest.main()
