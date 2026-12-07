from datetime import datetime, timedelta, timezone

import pytest

from pyoctopus.ui import format as fmt


@pytest.mark.parametrize("value, expected", [
    (None, "n/a"), (0, "0 B"), (1023, "1023 B"), (1024, "1.0 KiB"), (1536, "1.5 KiB"),
    (5 * 1024 ** 3, "5.0 GiB"), (3 * 1024 ** 5, "3072.0 TiB"),
])
def test_human_bytes(value, expected):
    assert fmt.human_bytes(value) == expected


def test_rate_and_percent():
    assert fmt.human_rate(None) == "-"
    assert fmt.human_rate(2048) == "2.0 KiB/s"
    assert fmt.percent(None) == "n/a" and fmt.percent(12.345) == "12.3%"


@pytest.mark.parametrize("value, style", [(None, "dim"), (10.0, "green"), (75.0, "yellow"), (95.0, "bold red")])
def test_level_style(value, style):
    assert fmt.level_style(value) == style


def test_bar():
    assert str(fmt.bar(None, 4)) == "░░░░  n/a"
    assert str(fmt.bar(50.0, 4)) == "██░░  50.0%"
    assert str(fmt.bar(150.0, 4)).startswith("████")


@pytest.mark.parametrize("seconds, expected", [
    (None, "n/a"), (59, "0m"), (3600 + 120, "1h 2m"), (2 * 86400 + 3 * 3600 + 4 * 60, "2d 3h 4m"),
])
def test_duration(seconds, expected):
    assert fmt.duration(seconds) == expected


def test_local_time():
    assert fmt.local_time(None) == "n/a"
    assert fmt.local_time("garbage") == "garbage"
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    assert fmt.local_time(stamp) == now.astimezone().strftime("%H:%M:%S")
    old = (now - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    assert len(fmt.local_time(old)) == len("YYYY-MM-DD HH:MM")


def test_plain_never_parses_markup():
    assert str(fmt.plain("[/][bold]x")) == "[/][bold]x"
    assert str(fmt.plain(None)) == ""
    assert str(fmt.unavailable("why")) == "Unavailable: why"
    assert fmt.epoch_time(None) == "n/a"


# ---- terminal-safety regression tests (Stage 3 review)

from pyoctopus.core.sanitize import sanitize  # noqa: E402


@pytest.mark.parametrize("raw, expected", [
    ("plain name", "plain name"),
    ("café ✓ 中文 😀", "café ✓ 中文 😀"),
    ("evil\x1b]0;T\x07", "evil\\x1b]0;T\\x07"),
    ("clear\x1b[2J", "clear\\x1b[2J"),
    ("nul\x00del\x7f", "nul\\x00del\\x7f"),
    ("c1\x9bcsi", "c1\\x9bcsi"),
    ("tab\there", "tab\\x09here"),
    ("line\nbreak", "line\\x0abreak"),
    ("cr\roverwrite", "cr\\x0doverwrite"),
    ("gpj\u202eexe", "gpj\\u202eexe"),
    ("iso\u2066late\u2069", "iso\\u2066late\\u2069"),
    (None, ""),
    (42, "42"),
])
def test_sanitize(raw, expected):
    assert sanitize(raw) == expected


def test_sanitize_can_keep_newlines_but_not_other_controls():
    assert sanitize("a\nb\x1b", keep_newlines=True) == "a\nb\\x1b"


def test_plain_and_unavailable_sanitise():
    assert str(fmt.plain("x\x1b[31m")) == "x\\x1b[31m"
    assert str(fmt.unavailable("bad\x07")) == "Unavailable: bad\\x07"


def test_log_formatter_escapes_control_characters():
    import logging

    from pyoctopus.core.logging_setup import SafeFormatter
    record = logging.LogRecord("pyoctopus.x", logging.INFO, __file__, 1, "proc=%s", ("e\x1b[2Jvil\u202e",), None)
    assert SafeFormatter("%(message)s").format(record) == "proc=e\\x1b[2Jvil\\u202e"


def test_cpu_status_labels_and_pending_timer():
    from pyoctopus.services.alerts import CpuStatus
    assert fmt.cpu_status(None).plain == "Status: measuring…"
    assert fmt.cpu_status(CpuStatus("normal", 20.0)).plain == "Status: Normal"
    elevated = fmt.cpu_status(CpuStatus("elevated", 80.0, "warning", 75.0, 12.0, 30.0))
    assert elevated.plain == "Status: Elevated\n75%+ for 12 s (warning at 30 s)"
    critical = fmt.cpu_status(CpuStatus("critical", 95.0))
    assert critical.plain == "Status:  CRITICAL "
    assert any("red" in str(span.style) for span in critical.spans)
