"""Parse log lines (plain text or JSON lines) into :class:`LogRecord` objects.

Plain-text lines are parsed heuristically:

* the first recognised timestamp is located (whichever appears earliest in the
  line):

  - ISO-8601 (``2026-12-31 10:00:01``, ``2026-12-31T10:00:01.123Z``,
    ``2026-12-31T10:00:01+08:00``);
  - ``YYYY/MM/DD HH:MM:SS``;
  - ``MM/DD/YYYY HH:MM:SS`` (US order, falling back to day-first when the
    month position is not a valid month);
  - syslog ``Mon DD HH:MM:SS`` (no year in the line; the supplied
    ``default_year`` or the current UTC year is used);
  - plain epoch numbers (seconds, milliseconds or microseconds, optionally
    with a fractional part), rejected unless they land between 2000 and 2100;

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
_SLASH_TS = re.compile(
    r"(?<!\d)(\d{4})/(\d{2})/(\d{2})[ T](\d{2}:\d{2}:\d{2})(?:[.,](\d{1,6}))?(?!\d)"
)
_US_SLASH_TS = re.compile(
    r"(?<!\d)(\d{1,2})/(\d{1,2})/(\d{4})[ T](\d{2}:\d{2}:\d{2})(?:[.,](\d{1,6}))?(?!\d)"
)
_SYSLOG_TS = re.compile(
    r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+"
    r"(\d{2}:\d{2}:\d{2})(?:[.,](\d{1,6}))?\b"
)
_EPOCH_TS = re.compile(r"(?<![\w.])(\d{9,16})(?:\.(\d{1,9}))?(?!\d)")
_SEVERITY_RE = re.compile(r"\b(FATAL|CRITICAL|CRIT|ERROR|ERR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b")
_STRIP_CHARS = " \t[](){}<>:|-"

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# Epoch numbers outside this range (2000-01-01 .. 2100-01-01, UTC) are treated
# as ordinary numbers so that ids / counters are not mistaken for timestamps.
_EPOCH_MIN_SECONDS = 946684800
_EPOCH_MAX_SECONDS = 4102444800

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


def _build_naive(year: int, month: int, day: int, time_part: str, frac: str | None) -> datetime | None:
    base = f"{year:04d}-{month:02d}-{day:02d}T{time_part}"
    if frac:
        base += "." + frac.ljust(6, "0")[:6]
    try:
        return datetime.fromisoformat(base)
    except ValueError:
        return None


def _parse_slash(match: re.Match[str]) -> datetime | None:
    year, month, day, time_part, frac = match.groups()
    return _build_naive(int(year), int(month), int(day), time_part, frac)


def _parse_us_slash(match: re.Match[str]) -> datetime | None:
    first, second, year, time_part, frac = match.groups()
    parsed = _build_naive(int(year), int(first), int(second), time_part, frac)
    if parsed is not None:
        return parsed
    return _build_naive(int(year), int(second), int(first), time_part, frac)


def _parse_syslog(match: re.Match[str], default_year: int | None) -> datetime | None:
    month_name, day, time_part, frac = match.groups()
    year = default_year if default_year is not None else datetime.now(timezone.utc).year
    return _build_naive(year, _MONTHS[month_name], int(day), time_part, frac)


def _parse_epoch(match: re.Match[str]) -> datetime | None:
    digits, frac = match.groups()
    value = float(digits + ("." + frac if frac else ""))
    length = len(digits)
    if length <= 10:
        seconds = value
    elif length == 13:
        seconds = value / 1000.0
    elif length == 16:
        seconds = value / 1_000_000.0
    else:
        return None
    if not (_EPOCH_MIN_SECONDS <= seconds < _EPOCH_MAX_SECONDS):
        return None
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(tzinfo=None)
    except (OverflowError, OSError, ValueError):
        return None


def _find_timestamp(text: str, default_year: int | None = None) -> tuple[datetime | None, re.Match[str] | None]:
    best: tuple[int, int, datetime, re.Match[str]] | None = None

    def offer(priority: int, match: re.Match[str], parsed: datetime | None) -> None:
        nonlocal best
        if parsed is None:
            return
        key = (match.start(), priority)
        if best is None or key < (best[0], best[1]):
            best = (match.start(), priority, parsed, match)

    for match in _ISO_TS.finditer(text):
        offer(0, match, _parse_iso(match))
    for match in _SLASH_TS.finditer(text):
        offer(1, match, _parse_slash(match))
    for match in _US_SLASH_TS.finditer(text):
        offer(2, match, _parse_us_slash(match))
    for match in _SYSLOG_TS.finditer(text):
        offer(3, match, _parse_syslog(match, default_year))
    for match in _EPOCH_TS.finditer(text):
        offer(4, match, _parse_epoch(match))
    if best is None:
        return None, None
    return best[2], best[3]


def parse_timestamp(text: str, default_year: int | None = None) -> datetime | None:
    """Return the first recognised timestamp in ``text`` as naive UTC, or ``None``.

    ``default_year`` supplies the year for syslog-style timestamps, which carry
    no year; it defaults to the current UTC year.
    """
    return _find_timestamp(text, default_year)[0]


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


def parse_record(
    line: str,
    line_no: int = 1,
    json_field: str | None = None,
    default_year: int | None = None,
) -> LogRecord:
    """Parse a single non-empty log line (plain text or a JSON object)."""
    raw = line.rstrip("\r\n")
    stripped = raw.strip()
    if stripped.startswith("{"):
        record = _parse_json_line(stripped, raw, line_no, json_field)
        if record is not None:
            return record

    timestamp, ts_match = _find_timestamp(raw, default_year)
    sev_match = _SEVERITY_RE.search(raw)
    severity = normalise_severity(sev_match.group(1)) if sev_match else None
    message = _content_without_metadata(raw, ts_match, sev_match)
    if not message:
        message = raw.strip()
    return LogRecord(line_no=line_no, raw=raw, message=message, severity=severity, timestamp=timestamp)


def parse_record_lines(
    lines: list[str],
    line_no: int = 1,
    json_field: str | None = None,
    default_year: int | None = None,
) -> LogRecord:
    """Parse a logical record made of one header line plus continuation lines.

    The header line decides the timestamp and severity; continuation lines
    (stack frames, wrapped messages) are appended to the message so the record
    is mined as one unit.
    """
    header = parse_record(lines[0], line_no=line_no, json_field=json_field, default_year=default_year)
    if len(lines) == 1:
        return header
    continuation = [line.strip() for line in lines[1:] if line.strip()]
    message = "\n".join([header.message, *continuation]).strip()
    raw = "\n".join(line.rstrip("\r\n") for line in lines)
    return LogRecord(
        line_no=line_no,
        raw=raw,
        message=message,
        severity=header.severity,
        timestamp=header.timestamp,
    )


def _only_metadata_prefix(text: str, position: int) -> bool:
    return all(char in _STRIP_CHARS for char in text[:position])


def starts_record(line: str, default_year: int | None = None) -> bool:
    """Return ``True`` when ``line`` looks like the start of a new log record.

    A line starts a record when it is a JSON object or when a recognised
    timestamp or upper-case severity token appears at its beginning (only
    punctuation/whitespace such as ``[`` may precede it). Everything else is a
    continuation line, e.g. stack-trace frames or wrapped messages.
    """
    stripped = line.strip()
    if not stripped:
        return False
    if stripped.startswith("{"):
        return True
    _timestamp, ts_match = _find_timestamp(line, default_year)
    if ts_match is not None and _only_metadata_prefix(line, ts_match.start()):
        return True
    sev_match = _SEVERITY_RE.search(line)
    if sev_match is not None and _only_metadata_prefix(line, sev_match.start()):
        return True
    return False
