# logmine

**Turn raw log files into a one-page summary**: what messages recur, how often each severity shows up, and which time windows are abnormal.

`logmine` parses plain-text or JSON-lines logs, collapses thousands of lines into a handful of **templates** with [Drain](https://jiemingzhu.github.io/pub/pjhe_icws2017.pdf) (an online log-clustering algorithm), then buckets records into fixed time windows and flags **volume spikes** and **error spikes** against the median window.

Zero third-party dependencies, Python 3.10+.

```
$ python -m logmine examples/sample.log
logmine: 1 file(s), 81 lines, 9 templates
input: examples/sample.log

severity: ERROR 19, INFO 52, WARNING 10
error lines: 19 (23.5% of classified lines)

top templates (9 of 9)
   1.    20x  INFO  GET /api/orders/<*> returned <*> in <*>ms
        e.g. GET /api/orders/8821 returned 200 in 34ms
   2.    12x  ERROR  payment failed for order <*>: <*> <*>
        e.g. payment failed for order 5512: gateway timeout
   3.    10x  WARNING  slow query on orders took <*>ms
        e.g. slow query on orders took 1820ms
   ...
timeline (60s windows, 7 with data, 81/81 lines timestamped)
  2026-12-31 10:00:00     12 lines     1 errors
  ...
  2026-12-31 10:04:00     28 lines    14 errors
  ...

anomalies (2)
  [error_spike] 2026-12-31 10:04:00  14 errors (50% of 28 lines), median 1 errors in other windows
  [volume_spike] 2026-12-31 10:04:00  28 lines vs median 8 in other windows (3.5x)
```

## Features

- **Template mining** - Drain prefix tree with configurable depth, similarity threshold and max children. Variable tokens (numbers, UUIDs, IPs, hex literals) are masked to `<*>` before clustering.
- **Flexible parsing** - plain-text lines with ISO-8601, `YYYY/MM/DD HH:MM:SS`, `MM/DD/YYYY HH:MM:SS`, syslog (`Mon DD HH:MM:SS`) or epoch (s/ms/us) timestamps and uppercase severity tokens, or JSON lines (`message`/`msg`/`text`/`line`/`event`, `level`/`severity`/`levelname`, `timestamp`/`time`/`ts`/`@timestamp`).
- **Multiline records** - `--multiline` folds lines that do not start a record (stack-trace frames, wrapped messages) into the preceding record so a traceback is mined as one template.
- **Baseline compare** - `--save-baseline FILE` stores a run as JSON; `--compare-baseline FILE` reports new / gone / changed templates and new / gone anomaly windows.
- **Timeline** - records are bucketed into fixed windows (default 60 s); empty windows are not listed.
- **Anomaly detection** - volume spikes (count >= factor x median of the other windows, with a minimum count) and error spikes (many errors and a high error share, >= 2x the median error count in other windows).
- **Reports** - plain text, Markdown, or JSON; write to a file for CI artefacts.
- **CI friendly** - exit code `0` report produced, `2` bad arguments or unreadable input.

## Installation

```bash
# run from a checkout
python -m logmine --help
python -m logmine examples/sample.log

# or install (provides the `logmine` command)
pip install -e .
logmine examples/sample.log
```

## Usage

```
logmine FILE [FILE ...] [--format {text,markdown,json}] [--top N]
        [--window SECONDS] [--depth N] [--threshold F] [--max-children N]
        [--json-field NAME] [--spike-factor F] [--min-count N] [-o FILE]
        [--multiline] [--save-baseline FILE] [--compare-baseline FILE]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `FILE ...` | - | One or more log files (plain text or JSON lines). |
| `--format` | `text` | `text`, `markdown` or `json`. |
| `--top N` | `10` | How many templates to list. |
| `--window SECONDS` | `60` | Timeline window size. |
| `--depth N` | `4` | Drain prefix-tree depth (number of leading tokens used to route a line; deeper = more clusters). |
| `--threshold F` | `0.5` | Drain similarity threshold in `(0, 1]`; lower values merge more aggressively. |
| `--max-children N` | `100` | Maximum children per prefix-tree node. |
| `--json-field NAME` | - | For JSON lines, the field to mine as the message (otherwise `message`/`msg`/`text`/`line`/`event` are tried, falling back to the raw line). |
| `--spike-factor F` | `3.0` | A window is a volume spike when its line count is at least this many times the median of the other windows. |
| `--min-count N` | `3` | Minimum lines in a window for a volume spike. |
| `-o, --output FILE` | - | Write the report to `FILE`; prints a one-line summary to stderr. |
| `--multiline` | off | Fold lines that do not start a record (no leading timestamp/severity) into the previous record; a traceback counts as one template. |
| `--save-baseline FILE` | - | Save this run as a JSON baseline. |
| `--compare-baseline FILE` | - | Compare this run with a saved baseline and append a diff section (or a `comparison` key in JSON). |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Report produced (even if anomalies were found). |
| `2` | Bad arguments or an input file could not be read. |

## How it works

1. **Parse** (`parser.py`) - each non-blank line becomes a `LogRecord(line_no, raw, message, severity, timestamp)`. The first ISO-8601 (`2026-12-31 10:00:01`, `2026-12-31T10:00:01.123Z`, `+08:00`) or `YYYY/MM/DD HH:MM:SS` timestamp and the first uppercase severity token are located; both are removed from the line so template mining focuses on the message. Timestamps are normalised to naive UTC. Severity aliases: `TRACE`/`DEBUG`, `INFO`, `WARN`/`WARNING`, `ERR`/`ERROR`, `CRIT`/`CRITICAL`/`FATAL`. Only `ERROR` and `CRITICAL` count as errors.
2. **Mine** (`drain.py`) - messages are tokenised on whitespace; a token that is a UUID, IP (optionally with port) or `0x` hex literal becomes `<*>` as a whole, and digit runs inside other tokens are replaced individually (`id=123` -> `id=<*>`). Lines enter a depth-`d` prefix tree keyed by their first `d` tokens and join the most similar cluster in the leaf when positional similarity is at least `--threshold`; otherwise they start a new cluster. Merging replaces differing positions with `<*>`.
3. **Analyse** (`analyze.py`) - records with timestamps are bucketed into `--window`-second windows. A window is a **volume spike** when it has at least `--min-count` lines and its count is at least `--spike-factor` times the median count of all other windows (never fires with fewer than 3 windows in total). A window is an **error spike** when it has at least 3 errors and an error share of at least 20%; if the other windows have a non-zero median error count, it must also be at least 2x that median.
4. **Report** (`report.py`) - templates are sorted by count (then id); the report lists severities, the top templates with one real example each, the timeline, and the anomalies.

## Library use

```python
from logmine import build_report, render_markdown, read_files

lines, names = read_files(["app.log", "worker.log"])
report = build_report(lines, files=names, window_seconds=300, top_n=5)
print(render_markdown(report))
print(report.top_templates[0].template_str, report.error_share)
```

Lower-level pieces are exported too: `parse_record`, `parse_timestamp`, `DrainMiner`, `mask_line`, `analyze_timeline`, `bucket_windows`, `detect_volume_spikes`, `detect_error_spikes`, `severity_counts`, `render_text`, `render_markdown`, `to_dict`, `to_json`.

## Limitations

- Timestamps without dates, or formats other than ISO-8601 / `YYYY/MM/DD HH:MM:SS` / `MM/DD/YYYY HH:MM:SS` / syslog / epoch (s/ms/us), are not recognised; such lines still count toward templates and severities but not toward the timeline. Syslog timestamps have no year: pass `default_year=` to `parse_record` / `build_report` (otherwise the current year is used).
- Severities are matched case-sensitively as uppercase tokens; lowercase `error` in free text is ignored.
- The Drain implementation is intentionally small: fixed depth, greedy leaf matching, no token-position weighting.
- Multiline grouping is a heuristic: a continuation line is anything that does not start with a recognised timestamp, severity token or JSON object. A plain-text log without any metadata therefore folds into one giant record — do not use `--multiline` there.
- Spike detection needs at least 3 non-empty windows; with very few windows anomalies are rarely reported.

## Project layout

```
logmine/
  logmine/
    parser.py     log line -> LogRecord (timestamp, severity, message)
    drain.py      token masking + Drain prefix-tree template mining
    analyze.py    windowing, severity counts, spike detection
    pipeline.py   files -> parsed records -> report data
    report.py     text / markdown / json rendering
    baseline.py   save / load / compare two runs
    cli.py        argument parsing and exit codes
  examples/sample.log
  tests/          unittest suite
```

## Development

```bash
python -m unittest discover -s tests -v
python -m logmine examples/sample.log --format markdown
```

## License

MIT - see [LICENSE](LICENSE).
