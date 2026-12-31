import unittest
from datetime import datetime

from logmine.analyze import (
    Anomaly,
    WindowStats,
    analyze_timeline,
    bucket_windows,
    detect_error_spikes,
    detect_volume_spikes,
    is_error,
    severity_counts,
)
from logmine.parser import LogRecord, parse_record


def rec(ts: str | None, severity: str | None = "INFO", message: str = "m") -> LogRecord:
    text = " ".join(part for part in (ts, severity, message) if part)
    return parse_record(text, line_no=1)


def win(minute: int, total: int, errors: int = 0) -> WindowStats:
    return WindowStats(start=datetime(2026, 12, 31, 10, minute, 0), total=total, errors=errors)


class SeverityTest(unittest.TestCase):
    def test_counts_and_error_flag(self):
        records = [rec("2026-12-31 10:00:01", "INFO"), rec("2026-12-31 10:00:02", "WARN"), rec("2026-12-31 10:00:03", "ERROR"), rec(None, None, "no metadata")]
        self.assertEqual(severity_counts(records), {"ERROR": 1, "INFO": 1, "WARNING": 1})
        self.assertTrue(is_error(records[2]))
        self.assertFalse(is_error(records[0]))
        self.assertFalse(is_error(records[3]))
        self.assertTrue(is_error(rec("2026-12-31 10:00:04", "FATAL")))


class BucketWindowsTest(unittest.TestCase):
    def test_groups_by_minute_and_skips_missing_timestamps(self):
        records = [
            rec("2026-12-31 10:00:05"),
            rec("2026-12-31 10:00:40", "ERROR"),
            rec("2026-12-31 10:01:10"),
            rec("2026-12-31 10:03:00", "CRITICAL"),
            rec(None, "INFO", "no timestamp"),
        ]
        windows = bucket_windows(records, 60)
        self.assertEqual([w.start for w in windows], [datetime(2026, 12, 31, 10, m, 0) for m in (0, 1, 3)])
        self.assertEqual([(w.total, w.errors) for w in windows], [(2, 1), (1, 0), (1, 1)])
        self.assertAlmostEqual(windows[0].error_rate, 0.5)
        self.assertEqual(windows[1].error_rate, 0.0)

    def test_larger_window_merges_minutes(self):
        records = [
            rec("2026-12-31 10:00:05"),
            rec("2026-12-31 10:00:40"),
            rec("2026-12-31 10:01:10", "ERROR"),
            rec("2026-12-31 10:03:00"),
        ]
        windows = bucket_windows(records, 300)
        self.assertEqual(len(windows), 1)
        self.assertEqual(windows[0].start, datetime(2026, 12, 31, 10, 0, 0))
        self.assertEqual((windows[0].total, windows[0].errors), (4, 1))

    def test_invalid_window(self):
        with self.assertRaises(ValueError):
            bucket_windows([], 0)


class VolumeSpikeTest(unittest.TestCase):
    def test_flags_window_far_above_median(self):
        windows = [win(0, 2), win(1, 2), win(2, 2), win(3, 20), win(4, 2), win(5, 2)]
        anomalies = detect_volume_spikes(windows, factor=3.0, min_count=3)
        self.assertEqual(len(anomalies), 1)
        anomaly = anomalies[0]
        self.assertIsInstance(anomaly, Anomaly)
        self.assertEqual(anomaly.kind, "volume_spike")
        self.assertEqual(anomaly.window_start, datetime(2026, 12, 31, 10, 3, 0))
        self.assertEqual((anomaly.value, anomaly.baseline), (20.0, 2.0))
        self.assertAlmostEqual(anomaly.ratio, 10.0)
        self.assertIn("20 lines vs median 2", anomaly.detail)

    def test_uniform_windows_have_no_anomaly(self):
        self.assertEqual(detect_volume_spikes([win(i, 5) for i in range(6)]), [])

    def test_needs_at_least_three_windows(self):
        self.assertEqual(detect_volume_spikes([win(0, 1), win(1, 100)]), [])

    def test_min_count_and_factor_are_respected(self):
        windows = [win(i, 2) for i in range(4)] + [win(4, 5)]
        self.assertEqual(detect_volume_spikes(windows, factor=3.0, min_count=3), [])  # 5 < 3*2
        flagged = detect_volume_spikes(windows, factor=2.0, min_count=3)
        self.assertEqual(len(flagged), 1)
        self.assertAlmostEqual(flagged[0].ratio, 2.5)
        self.assertEqual(detect_volume_spikes(windows, factor=2.0, min_count=10), [])

    def test_zero_median_is_skipped(self):
        self.assertEqual(detect_volume_spikes([win(0, 0), win(1, 0), win(2, 0), win(3, 9), win(4, 0)]), [])


class ErrorSpikeTest(unittest.TestCase):
    def normal_windows(self):
        return [win(0, 10, 1), win(1, 10, 1), win(2, 10, 0), win(3, 30, 12), win(4, 10, 1)]

    def test_flags_error_burst(self):
        anomalies = detect_error_spikes(self.normal_windows())
        self.assertEqual(len(anomalies), 1)
        anomaly = anomalies[0]
        self.assertEqual(anomaly.kind, "error_spike")
        self.assertEqual(anomaly.window_start, datetime(2026, 12, 31, 10, 3, 0))
        self.assertEqual((anomaly.value, anomaly.baseline), (12.0, 1.0))
        self.assertAlmostEqual(anomaly.ratio, 12.0)
        self.assertIn("12 errors (40% of 30 lines)", anomaly.detail)

    def test_low_error_rate_is_not_a_spike(self):
        windows = [win(0, 100, 1), win(1, 100, 1), win(2, 100, 6), win(3, 100, 1)]
        self.assertEqual(detect_error_spikes(windows), [])

    def test_min_errors_threshold(self):
        windows = [win(0, 10, 1), win(1, 10, 1), win(2, 10, 2), win(3, 10, 1)]
        self.assertEqual(detect_error_spikes(windows, min_errors=3), [])
        flagged = detect_error_spikes(windows, min_errors=2)
        self.assertEqual([a.window_start for a in flagged], [datetime(2026, 12, 31, 10, 2, 0)])

    def test_burst_must_stand_out_from_other_windows(self):
        windows = [win(0, 10, 5), win(1, 10, 5), win(2, 10, 8), win(3, 10, 5)]
        self.assertEqual(detect_error_spikes(windows, factor=2.0), [])
        flagged = detect_error_spikes(windows, factor=1.5)
        self.assertEqual(len(flagged), 1)

    def test_zero_baseline_and_too_few_windows(self):
        windows = [win(0, 10, 0), win(1, 10, 0), win(2, 10, 4), win(3, 10, 0)]
        flagged = detect_error_spikes(windows)
        self.assertEqual(len(flagged), 1)
        self.assertEqual((flagged[0].baseline, flagged[0].ratio), (0.0, 4.0))
        self.assertEqual(detect_error_spikes([win(0, 10, 0), win(1, 10, 9)]), [])


class AnalyzeTimelineTest(unittest.TestCase):
    def test_end_to_end(self):
        records = []
        plan = [(0, 3, 0), (1, 3, 0), (2, 3, 0), (3, 3, 0), (4, 12, 6), (5, 3, 0)]
        for minute, total, errors in plan:
            for index in range(total):
                severity = "ERROR" if index < errors else "INFO"
                records.append(rec(f"2026-12-31 10:{minute:02d}:{index + 1:02d}", severity, "job handled"))
        records.append(rec(None, "INFO", "no timestamp here"))

        timeline = analyze_timeline(records, window_seconds=60)
        self.assertEqual(timeline.window_seconds, 60)
        self.assertEqual(timeline.total_records, 28)
        self.assertEqual(timeline.with_timestamps, 27)
        self.assertEqual(timeline.severity_counts, {"ERROR": 6, "INFO": 22})
        self.assertEqual(len(timeline.windows), 6)
        self.assertEqual([w.total for w in timeline.windows], [3, 3, 3, 3, 12, 3])
        self.assertEqual([w.errors for w in timeline.windows], [0, 0, 0, 0, 6, 0])
        self.assertEqual([(a.kind, a.window_start) for a in timeline.anomalies], [
            ("error_spike", datetime(2026, 12, 31, 10, 4, 0)),
            ("volume_spike", datetime(2026, 12, 31, 10, 4, 0)),
        ])

    def test_no_records(self):
        timeline = analyze_timeline([], window_seconds=60)
        self.assertEqual((timeline.total_records, timeline.with_timestamps, timeline.windows, timeline.anomalies), (0, 0, [], []))


if __name__ == "__main__":
    unittest.main()
