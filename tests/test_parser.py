import unittest
from datetime import datetime, timezone

from logmine.parser import LogRecord, normalise_severity, parse_record, parse_timestamp


class TimestampTest(unittest.TestCase):
    def test_iso_space_separated(self):
        self.assertEqual(parse_timestamp("2026-12-31 10:00:01"), datetime(2026, 12, 31, 10, 0, 1))

    def test_iso_t_with_z_and_millis(self):
        self.assertEqual(parse_timestamp("2026-12-31T10:00:01.123Z"), datetime(2026, 12, 31, 10, 0, 1, 123000))

    def test_offset_is_converted_to_naive_utc(self):
        self.assertEqual(parse_timestamp("2026-12-31T10:00:01+08:00"), datetime(2026, 12, 31, 2, 0, 1))
        self.assertEqual(parse_timestamp("2026-12-31T10:00:01-0130"), datetime(2026, 12, 31, 11, 30, 1))

    def test_comma_fraction(self):
        self.assertEqual(parse_timestamp("2026-12-31 10:00:01,5"), datetime(2026, 12, 31, 10, 0, 1, 500000))

    def test_slash_format(self):
        self.assertEqual(parse_timestamp("2026/12/31 10:00:01"), datetime(2026, 12, 31, 10, 0, 1))

    def test_embedded_in_brackets(self):
        self.assertEqual(parse_timestamp("[2026-12-31 10:00:01] boot"), datetime(2026, 12, 31, 10, 0, 1))

    def test_no_timestamp(self):
        self.assertIsNone(parse_timestamp("just a plain message"))
        self.assertIsNone(parse_timestamp(""))

    def test_invalid_date_returns_none(self):
        self.assertIsNone(parse_timestamp("2026-13-45 10:00:01"))


class SeverityTest(unittest.TestCase):
    def test_aliases(self):
        self.assertEqual(normalise_severity("warn"), "WARNING")
        self.assertEqual(normalise_severity("WARNING"), "WARNING")
        self.assertEqual(normalise_severity("fatal"), "CRITICAL")
        self.assertEqual(normalise_severity("crit"), "CRITICAL")
        self.assertEqual(normalise_severity("err"), "ERROR")
        self.assertEqual(normalise_severity("trace"), "DEBUG")
        self.assertIsNone(normalise_severity(None))
        self.assertIsNone(normalise_severity("notice"))


class PlainRecordTest(unittest.TestCase):
    def test_full_line(self):
        record = parse_record("2026-12-31 10:00:01 INFO user 1042 logged in", line_no=7)
        self.assertIsInstance(record, LogRecord)
        self.assertEqual(record.line_no, 7)
        self.assertEqual(record.severity, "INFO")
        self.assertEqual(record.timestamp, datetime(2026, 12, 31, 10, 0, 1))
        self.assertEqual(record.message, "user 1042 logged in")
        self.assertEqual(record.raw, "2026-12-31 10:00:01 INFO user 1042 logged in")

    def test_bracket_style(self):
        record = parse_record("[2026-12-31 10:00:01] ERROR payment failed")
        self.assertEqual(record.severity, "ERROR")
        self.assertEqual(record.message, "payment failed")
        self.assertEqual(record.timestamp, datetime(2026, 12, 31, 10, 0, 1))

    def test_severity_after_timestamp_is_removed_from_message(self):
        record = parse_record("2026-12-31 10:00:01,123 [WARNING] slow query took 1820ms")
        self.assertEqual(record.severity, "WARNING")
        self.assertEqual(record.timestamp, datetime(2026, 12, 31, 10, 0, 1, 123000))
        self.assertEqual(record.message, "slow query took 1820ms")

    def test_missing_metadata(self):
        record = parse_record("plain message without metadata", line_no=2)
        self.assertIsNone(record.severity)
        self.assertIsNone(record.timestamp)
        self.assertEqual(record.message, "plain message without metadata")
        self.assertEqual(record.line_no, 2)

    def test_only_uppercase_severity_tokens_are_recognised(self):
        self.assertIsNone(parse_record("error: disk full").severity)
        self.assertIsNone(parse_record("for more info see the docs").severity)
        self.assertEqual(parse_record("FATAL: cannot continue").severity, "CRITICAL")

    def test_trailing_newline_is_ignored(self):
        record = parse_record("2026-12-31 10:00:01 INFO hello\r\n")
        self.assertEqual(record.message, "hello")
        self.assertEqual(record.raw, "2026-12-31 10:00:01 INFO hello")

    def test_message_falls_back_to_raw_when_nothing_is_left(self):
        record = parse_record("INFO")
        self.assertEqual(record.severity, "INFO")
        self.assertEqual(record.message, "INFO")


class JsonRecordTest(unittest.TestCase):
    def test_standard_fields(self):
        line = '{"timestamp": "2026-12-31T10:00:01Z", "level": "error", "message": "payment failed for order 1"}'
        record = parse_record(line, line_no=3)
        self.assertEqual(record.severity, "ERROR")
        self.assertEqual(record.timestamp, datetime(2026, 12, 31, 10, 0, 1))
        self.assertEqual(record.message, "payment failed for order 1")
        self.assertEqual(record.line_no, 3)

    def test_numeric_epoch_seconds_and_milliseconds(self):
        expected = datetime.fromtimestamp(1798701601.5, tz=timezone.utc).replace(tzinfo=None)
        seconds = parse_record('{"time": 1798701601.5, "level": "INFO", "msg": "hello"}')
        millis = parse_record('{"ts": 1798701601500, "message": "hello"}')
        self.assertEqual(seconds.timestamp, expected)
        self.assertEqual(millis.timestamp, expected)

    def test_default_field_priority_and_custom_json_field(self):
        line = '{"msg": "from msg", "message": "from message", "level": "WARN"}'
        self.assertEqual(parse_record(line).message, "from message")
        self.assertEqual(parse_record(line, json_field="msg").message, "from msg")
        self.assertEqual(parse_record(line).severity, "WARNING")

    def test_missing_message_uses_raw_text(self):
        line = '{"level": "INFO", "count": 3}'
        record = parse_record(line)
        self.assertEqual(record.message, line)
        self.assertIsNone(record.timestamp)

    def test_non_string_message_is_json_encoded(self):
        record = parse_record('{"level": "INFO", "message": {"event": "login"}}')
        self.assertEqual(record.message, '{"event": "login"}')

    def test_non_dict_and_broken_json_fall_back_to_plain_parsing(self):
        self.assertEqual(parse_record("[1, 2, 3]").message, "[1, 2, 3]")
        broken = parse_record("{oops not json")
        self.assertEqual(broken.message, "{oops not json")
        self.assertIsNone(broken.severity)


if __name__ == "__main__":
    unittest.main()
