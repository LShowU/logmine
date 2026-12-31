"""Parse log lines (plain text or JSON lines) into :class:`LogRecord` objects.

Plain-text lines are parsed heuristically:

* the first ISO-8601-looking timestamp (``2026-12-31 10:00:01``,
  ``2026-12-31T10:00:01.123Z``, ``2026-12-31T10:00:01+08:00``) or
  ``YYYY/MM/DD HH:MM:SS`` timestamp is recognised;
* the first upper-case severity token (``FATAL``, ``CRITICAL``, ``ERROR``,
  ``WARN``, ``INFO``, ``DEBUG``, ...) is recognised;
* the timestamp and severity tokens are removed from the line to produce the
  ``message`` used for template mining, so clustering focuses on content.

All timestamps are normalised to **naive UTC** (timezone-aware values are
converted, naive values are assumed to already be UTC) so that windows are
comparable.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

SEVERITY_ALIASES: dict[str, str] = {
    "TRACE": "DEBUG",
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "WARN": "WARNING",
    "WARNING": "WARNING",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "CRIT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
}

ERROR_SEVERITIES = ("ERROR", "CRITICAL")

_ISO_TS = re.compile(
    r"\b(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?"
)
_SLASH_TS = re.compile(r"(?<!\d)(\d{4})/(\d{2})/(\d{2})[ T](\d{2}:\d{2}:\d{2})(?!\d)")
_SEVERITY_RE = re.compile(r"\b(FATAL|CRITICAL|CRIT|ERROR|ERR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b")
_STRIP_CHARS = " \t[](){}<>:|-"

_JSON_MESSAGE_FIELDS = ("message", "msg", "text", "line", "event")
_JSON_LEVEL_FIELDS = ("level", "severity", "levelname", "lvl")
_JSON_TIME_FIELDS = ("timestamp", "time", "ts", "@timestamp", "datetime")


@dataclass(frozen=True)
class LogRecord:
    line_no: int
    raw: str
    message: str  # content used for template mining (timestamp / severity stripped)
    severity: str | None = None
    timestamp: datetime | None = None


def normalise_severity(value: object) -> str | None:
    if value is None:
        return None
    return SEVERITY_ALIASES.get(str(value).strip().upper())


def _to_naive_utc(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _parse_iso(match: re.Match[str]) -> datetime | None:
    date_part, time_part, frac, tz = match.groups()
    base = f"{date_part}T{time_part}"
    if frac:
        base += "." + frac.ljust(6, "0")[:6]
    if tz:
        base += "+00:00" if tz == "Z" else (tz if ":" in tz else tz[:3] + ":" + tz[3:])
    try:
        return _to_naive_utc(datetime.fromisoformat(base))
    except ValueError:
        return None


def _find_timestamp(text: str) -> tuple[datetime | None, re.Match[str] | None]:
    for match in _ISO_TS.finditer(text):
        parsed = _parse_iso(match)
        if parsed is not None:
            return parsed, match
    match = _SLASH_TS.search(text)
    if match:
        year, month, day, time_part = match.groups()
        try:
            parsed = datetime.strptime(f"{year}-{month}-{day} {time_part}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None, None
        return parsed, match
    return None, None


def parse_timestamp(text: str) -> datetime | None:
    """Return the first recognised timestamp in ``text`` as naive UTC, or ``None``."""
    return _find_timestamp(text)[0]


def _timestamp_from_value(value: object) -> datetime | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 1e11:  # milliseconds
            seconds /= 1000.0
        if seconds > 1e11:  # microseconds
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        return parse_timestamp(value)
    return None


def _content_without_metadata(text: str, ts_match: re.Match[str] | None, sev_match: re.Match[str] | None) -> str:
    spans = [m.span() for m in (ts_match, sev_match) if m is not None]
    if not spans:
        return text.strip()
    for start, end in sorted(spans, reverse=True):
        text = text[:start] + " " + text[end:]
    return text.strip(_STRIP_CHARS)


def _parse_json_line(stripped: str, raw: str, line_no: int, json_field: str | None) -> LogRecord | None:
    try:
        data = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None

    message: str | None = None
    if json_field is not None and json_field in data:
        message = _stringify(data[json_field])
    else:
        for field in _JSON_MESSAGE_FIELDS:
            if field in data and data[field] is not None:
                message = _stringify(data[field])
                break
    if message is None:
        message = raw.strip()

    severity = None
    for field in _JSON_LEVEL_FIELDS:
        if field in data:
            severity = normalise_severity(data[field])
            if severity:
                break

    timestamp = None
    for field in _JSON_TIME_FIELDS:
        if field in data:
            timestamp = _timestamp_from_value(data[field])
            if timestamp is not None:
                break

    return LogRecord(line_no=line_no, raw=raw, message=message.strip(), severity=severity, timestamp=timestamp)


def _stringify(value: object) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


def parse_record(line: str, line_no: int = 1, json_field: str | None = None) -> LogRecord:
    """Parse a single non-empty log line (plain text or a JSON object)."""
    raw = line.rstrip("\r\n")
    stripped = raw.strip()
    if stripped.startswith("{"):
        record = _parse_json_line(stripped, raw, line_no, json_field)
        if record is not None:
            return record

    timestamp, ts_match = _find_timestamp(raw)
    sev_match = _SEVERITY_RE.search(raw)
    severity = normalise_severity(sev_match.group(1)) if sev_match else None
    message = _content_without_metadata(raw, ts_match, sev_match)
    if not message:
        message = raw.strip()
    return LogRecord(line_no=line_no, raw=raw, message=message, severity=severity, timestamp=timestamp)
