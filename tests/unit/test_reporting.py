"""Audit & Reporting (Stage 8.1): searching the audit trail, building reports, export paths and writing.

Everything uses the temporary database and directories under tmp_path; nothing outside them is written.
"""

import csv
import datetime as dt
import hashlib
import io
import json
import os
import stat
from pathlib import Path

import pytest

from pyoctopus.core.errors import ValidationError
from pyoctopus.core.results import Outcome
from pyoctopus.db.repositories import (
    FirewallActionRepository,
    ReportRepository,
    SecurityEventRepository,
    SystemEventRepository,
    UserActivityRepository,
)
from pyoctopus.services.audit import AuditService
from pyoctopus.services.reporting import (
    AuditFilter,
    AuditReporter,
    ExportError,
    ExportTarget,
    command_text,
    default_filename,
    parse_query,
    resolve_export_path,
    to_csv,
    to_json,
    to_markdown,
    write_atomically,
)
from pyoctopus.services.security_audit import Finding, ScanResult

NOW = dt.datetime(2026, 11, 18, 12, 0, 0, tzinfo=dt.timezone.utc)


def stamp(minutes_ago: float) -> str:
    moment = NOW - dt.timedelta(minutes=minutes_ago)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@pytest.fixture
def clock():
    """Each audit entry reads the clock twice (start, finish): 3 days, 30 h, 90 min, 30 min, 5 min and
    1 min ago, then the present for later entries (exports)."""
    ages = (60 * 24 * 3, 60 * 30, 90, 30, 5, 1)
    times = iter([stamp(m) for m in ages for _ in range(2)] + [stamp(0)] * 1000)
    return lambda: next(times)


@pytest.fixture
def trail(db, clock):
    """Six audit entries of different modules, outcomes and ages, with linked rows."""
    audit = AuditService(db, actor="tester", clock=clock)
    fw, ua = FirewallActionRepository(db), UserActivityRepository(db)
    with audit.record(module="users", action="user.create", target="alice", command=["useradd", "alice"],
                      privileged=True) as e:                                          # 3 days ago
        ua.add(audit_id=e.id, username="alice", operation="create")
        e.finish_outcome(Outcome.SUCCESS)
    with audit.record(module="firewall", action="firewall.block_ip", target="deny from 203.0.113.9",
                      command=["ufw", "prepend", "deny", "from", "203.0.113.9"], privileged=True,
                      details={"before": {"active": True}}) as e:                    # 30 h ago
        fw.add(audit_id=e.id, operation="deny", direction="in", protocol="any", source="203.0.113.9",
               rule_text="deny from 203.0.113.9")
        e.finish_outcome(Outcome.SUCCESS)
    audit.record_cancelled(module="users", action="user.group_add", target="bob", details={"group": "developers"})
    with audit.record(module="services", action="service.stop", target="cron.service", privileged=True) as e:
        e.finish_outcome(Outcome.DENIED, "Refused: protected")                       # 30 min ago
    with audit.record(module="users", action="user.lock", target="=cmd|' /C calc'!A0") as e:
        ua.add(audit_id=e.id, username="carol", operation="lock")
        e.finish_outcome(Outcome.FAILURE, "passwd failed\nwith\x1b[31m colour", return_code=1)
    with audit.record(module="security", action="security.scan", target="local host") as e:
        e.finish_outcome(Outcome.SUCCESS, "13 passed · 5 warnings · 1 failed")       # 1 min ago
    return audit


@pytest.fixture
def home(tmp_path):
    path = tmp_path / "home"
    path.mkdir()
    return path


@pytest.fixture
def reporter(db, trail, tmp_path, home):
    temp = tmp_path / "tmp"
    temp.mkdir()
    return AuditReporter(db, trail, tmp_path / "reports", "testhost", home=home, temp_dirs=(temp,),
                         now=lambda: NOW)


def actions(page):
    return [r.entry["action"] for r in page.records]


# ---------------------------------------------------------------- filter parsing and queries

def test_parse_query_tokens():
    flt = parse_query("  alice  module:Users outcome:failed since:24h until:2026-11-18 ", NOW)
    assert flt.words == ("alice",) and flt.module == "users" and flt.outcome == "failure"
    assert flt.since == "2026-11-17T12:00:00.000Z" and flt.until == "2026-11-19T00:00:00.000Z"
    assert flt.active and flt.describe() == "alice  module:Users outcome:failed since:24h until:2026-11-18"
    assert parse_query("since:30m", NOW).since == "2026-11-18T11:30:00.000Z"
    assert parse_query("since:7d", NOW).since == "2026-11-11T12:00:00.000Z"
    assert parse_query("since:2026-11-01", NOW).since == "2026-11-01T00:00:00.000Z"
    assert parse_query("outcome:ok", NOW).outcome == "success"
    assert parse_query("outcome:refused", NOW).outcome == "denied"
    assert parse_query("module: target:x", NOW).words == ("module:", "target:x")      # not tokens: plain words
    empty = parse_query("   ", NOW)
    assert not empty.active and empty.describe() == "none" and AuditFilter().describe() == "none"


@pytest.mark.parametrize("text, message", [
    ("module:kernel", "Unknown module"), ("outcome:great", "Unknown outcome"),
    ("since:yesterday", "Invalid time"), ("until:2026-13-01", "Invalid time"), ("since:5w", "Invalid time"),
])
def test_parse_query_refusals(text, message):
    with pytest.raises(ValidationError, match=message):
        parse_query(text, NOW)


def test_page_is_newest_first_with_counts(reporter):
    page = reporter.page()
    assert actions(page) == ["security.scan", "user.lock", "service.stop", "user.group_add", "firewall.block_ip",
                             "user.create"]
    assert page.counts == {"success": 3, "failure": 1, "denied": 1, "cancelled": 1, "error": 0}
    assert page.matching == page.total == 6 and not page.truncated and not page.filter.active
    limited = reporter.page(limit=2)
    assert len(limited.records) == 2 and limited.truncated and limited.matching == 6


@pytest.mark.parametrize("query, expected", [
    ("module:users", ["user.lock", "user.group_add", "user.create"]),
    ("outcome:denied", ["service.stop"]),
    ("outcome:cancelled module:users", ["user.group_add"]),
    ("since:24h", ["security.scan", "user.lock", "service.stop", "user.group_add"]),
    ("until:2026-11-16", ["user.create"]),
    ("ALICE", ["user.create"]),                                         # target and linked username
    ("carol", ["user.lock"]),                                           # only in the linked user_activity row
    ("203.0.113.9", ["firewall.block_ip"]),                             # target, command and linked source
    ("developers", ["user.group_add"]),                                 # inside the JSON details
    ("protected", ["service.stop"]),                                    # the message
    ("ufw prepend", ["firewall.block_ip"]),                             # every word must match
    ("tester module:security", ["security.scan"]),                      # the actor
    ("100%", []), ("user_", []), ("a\\b", []),                          # LIKE wildcards are literal
    ("nothing-matches", []),
])
def test_filtering(reporter, query, expected):
    assert actions(reporter.page(reporter.parse(query))) == expected


def test_filtered_counts_and_total(reporter):
    page = reporter.page(reporter.parse("module:users"))
    assert page.matching == 3 and page.total == 6 and page.counts["success"] == 1 and page.counts["failure"] == 1
    assert page.filter.module == "users"


def test_linked_rows_are_attached(reporter, db):
    records = {r.entry["action"]: r for r in reporter.page().records}
    block = records["firewall.block_ip"]
    assert [row["source"] for row in block.firewall] == ["203.0.113.9"] and block.users == ()
    assert block.command == ["ufw", "prepend", "deny", "from", "203.0.113.9"]
    assert block.details == {"before": {"active": True}}
    assert [row["username"] for row in records["user.create"].users] == ["alice"]
    as_dict = block.as_dict()
    assert as_dict["is_privileged"] is True and as_dict["firewall_actions"][0] == {
        "backend": "ufw", "operation": "deny", "direction": "in", "port": None, "protocol": "any",
        "source": "203.0.113.9", "rule_text": "deny from 203.0.113.9"}
    assert reporter.record(block.id).firewall == block.firewall and reporter.record(9999) is None


def test_malformed_json_is_shown_not_hidden(reporter, db):
    db.execute("UPDATE audit_logs SET command = 'not json', details = '{broken' WHERE action = 'user.lock'")
    record = next(r for r in reporter.page().records if r.entry["action"] == "user.lock")
    assert record.command == "not json" and record.details == "{broken"
    assert command_text(record.command) == "not json" and command_text(None) == ""
    assert command_text(["sudo", "-n", "--", "ufw", "deny from"]) == "sudo -n -- ufw 'deny from'"


def test_many_entries_are_fetched_in_chunks(db, tmp_path, home):
    audit = AuditService(db, actor="bulk")
    fw = FirewallActionRepository(db)
    for n in range(1203):
        with audit.record(module="firewall", action="firewall.rule_add", target=f"rule {n}") as e:
            fw.add(audit_id=e.id, operation="allow", port=1 + n, protocol="tcp")
            e.finish_outcome(Outcome.SUCCESS)
    reporter = AuditReporter(db, audit, tmp_path / "reports", "h", home=home, now=lambda: NOW)
    page = reporter.page(limit=5000)
    assert len(page.records) == 1203 and all(len(r.firewall) == 1 for r in page.records)
    assert {r.firewall[0]["port"] - 1 for r in page.records} == set(range(1203))


# ---------------------------------------------------------------- reports

def scan_result():
    return ScanResult((Finding("ssh.permit_root_login", "SSH", "PermitRootLogin", "FAIL", "yes", "no", "r", "fix"),
                       Finding("ssh.x11", "SSH", "X11|Forwarding", "WARN", "yes", "no", "r", "fix"),
                       Finding("kernel.x", "Kernel", "k", "PASS", "1", "1", "r")),
                      "2026-11-18T11:59:00+00:00", True, ("a note",))


@pytest.fixture
def full_reporter(reporter, db):
    SecurityEventRepository(db).add(source="authlog", event_type="ssh_bruteforce", severity="high",
                                    src_ip="203.0.113.9", username="admin", count=6, detected_at=stamp(20))
    SecurityEventRepository(db).add(source="authlog", event_type="ssh_bruteforce", severity="high",
                                    src_ip="198.51.100.1", count=5, detected_at=stamp(60 * 48))
    system = SystemEventRepository(db)
    system.add(event_type="threshold_alert", severity="warning", message="CPU 95%", metrics={"cpu": 95},
               occurred_at=stamp(10))
    system.add(event_type="preflight", severity="warning", message="not shown", occurred_at=stamp(9))
    system.add(event_type="app_start", severity="info", message="not shown either", occurred_at=stamp(8))
    reporter.posture = scan_result
    return reporter


def test_report_contents(full_reporter):
    report = full_reporter.build(full_reporter.parse("since:24h"))
    data = report.as_dict()
    assert data["generated_at"] == "2026-11-18T12:00:00.000Z" and data["host"] == "testhost"
    assert data["generated_by"] == "tester" and data["filter"]["since"] == "2026-11-17T12:00:00.000Z"
    assert data["summary"] == {"entries": 4, "matching": 4, "total_in_database": 6,
                               "by_outcome": {"success": 1, "failure": 1, "denied": 1, "cancelled": 1, "error": 0}}
    assert [f["id"] for f in data["security_posture"]["findings"]] == ["ssh.permit_root_login", "ssh.x11"]
    assert data["security_posture"]["summary"] == "1 passed · 1 warnings · 1 failed"
    assert [e["src_ip"] for e in data["security_events"]] == ["203.0.113.9"]          # the 48 h old one is out
    assert [a["message"] for a in data["system_alerts"]] == ["CPU 95%"]
    assert data["system_alerts"][0]["metrics"] == {"cpu": 95}
    unbounded = full_reporter.build().as_dict()
    assert len(unbounded["security_events"]) == 2 and len(unbounded["audit_entries"]) == 6


def test_json_is_deterministic(full_reporter):
    first = to_json(full_reporter.build())
    assert first == to_json(full_reporter.build()) and first.endswith("\n")
    data = json.loads(first)
    assert list(data) == sorted(data) and data["audit_entries"][0]["action"] == "security.scan"
    lock = next(e for e in data["audit_entries"] if e["action"] == "user.lock")
    assert lock["message"] == "passwd failed\nwith\x1b[31m colour"                    # escaped by JSON itself
    assert "\\u001b" in first and "\x1b" not in first


def test_csv_neutralises_formulas_and_control_characters(full_reporter):
    text = to_csv(full_reporter.build())
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][:8] == ["id", "started_at", "finished_at", "actor", "module", "action", "target", "outcome"]
    assert len(rows) == 7
    lock = next(r for r in rows if r[5] == "user.lock")
    assert lock[6] == "'=cmd|' /C calc'!A0" and lock[11] == "passwd failed\\x0awith\\x1b[31m colour"
    assert lock[14] == "lock carol" and lock[9] == "no"
    block = next(r for r in rows if r[5] == "firewall.block_ip")
    assert block[10] == "ufw prepend deny from 203.0.113.9" and block[13] == "deny from 203.0.113.9"
    assert json.loads(block[12]) == {"before": {"active": True}} and block[9] == "yes"
    group = next(r for r in rows if r[5] == "user.group_add")
    assert group[10] == "" and group[13] == ""


def test_markdown_report(full_reporter):
    text = to_markdown(full_reporter.build())
    assert text.startswith("# PyOctopus audit and activity report\n") and "- Host: testhost" in text
    assert "| failure | 1 |" in text and "## Security posture" in text and "(with sudo)" in text
    assert "| WARN | SSH | X11\\|Forwarding | yes | no |" in text                       # pipes escaped
    assert "| 2026-11-18T11:40:00.000Z | high | ssh_bruteforce | 203.0.113.9 | admin | 6 |" in text
    assert "| warning | threshold_alert | CPU 95% |" in text
    lock = next(line for line in text.splitlines() if "user.lock" in line)
    assert "\x1b" not in text and "lock carol" in lock and "=cmd\\|' /C calc'!A0" in lock
    assert "ufw prepend deny from 203.0.113.9" in text and "| - |" in text           # empty cells


def test_markdown_without_scan_events_or_entries(reporter):
    text = to_markdown(reporter.build(reporter.parse("nothing-matches")))
    assert "No security scan was run in this session" in text and text.count("None in this period.") == 2
    assert "No entries match the filter." in text
    reporter.posture = lambda: ScanResult((), "2026-11-18T11:59:00+00:00", False)
    assert "No failed checks or warnings." in to_markdown(reporter.build())


# ---------------------------------------------------------------- export paths

def resolve(raw, fmt="json", **kw):
    return resolve_export_path(raw, fmt, **kw)


@pytest.fixture
def roots(tmp_path, home):
    temp = tmp_path / "tmp"
    temp.mkdir(exist_ok=True)
    return {"reports_dir": tmp_path / "reports", "home": home, "temp_dirs": (temp,)}


def test_export_paths_accepted(roots, home, tmp_path):
    target = resolve("report", **roots)
    assert target.path == Path(os.path.realpath(tmp_path / "reports")) / "report.json"
    assert stat.S_IMODE(os.stat(tmp_path / "reports").st_mode) == 0o700               # created private
    assert resolve("~/audit.CSV", "csv", **roots).path == Path(os.path.realpath(home)) / "audit.CSV"
    assert resolve(f"{tmp_path}/tmp/x.md", "md", **roots).name == "x.md"
    (home / "docs").mkdir()
    assert resolve("~/docs/r", "md", **roots).name == "r.md"
    (home / "link-to-docs").symlink_to(home / "docs")
    assert resolve("~/link-to-docs/r.json", **roots).directory == Path(os.path.realpath(home / "docs"))
    assert default_filename("csv", NOW).startswith("pyoctopus-report-2026111") and default_filename(
        "md", NOW).endswith(".md")


@pytest.mark.parametrize("raw, fmt, message", [
    ("", "json", "Enter a file name"), ("   ", "json", "Enter a file name"),
    ("../escape.json", "json", "'..' is not allowed"), ("~/../x.json", "json", "'..' is not allowed"),
    ("~root/x.json", "json", "your own home"), ("/etc/pyoctopus.json", "json", "only be saved under"),
    ("/usr/local/r.json", "json", "only be saved under"), ("/etc", "json", "only be saved under"),
    ("~/missing/r.json", "json", "does not exist"), ("~/", "json", "not a directory"),
    ("~/.hidden.json", "json", "hidden files"), ("report.csv", "json", "must end in .json"),
    ("report.json", "md", "must end in .md"), ("r\x1b[2J.json", "json", "control characters"),
    ("r\nx.json", "json", "control characters"), ("report", "pdf", "Unknown format"),
])
def test_export_path_refusals(roots, raw, fmt, message):
    with pytest.raises(ValidationError, match=message):
        resolve(raw, fmt, **roots)


def test_protected_and_existing_targets(roots, home):
    (home / ".ssh").mkdir()
    (home / ".gnupg" / "sub").mkdir(parents=True)
    for raw in ("~/.ssh/authorized_keys.json", "~/.gnupg/sub/r.json"):
        with pytest.raises(ValidationError, match="cannot be saved in ~/"):
            resolve(raw, **roots)
    (home / "via-link").symlink_to(home / ".ssh")
    with pytest.raises(ValidationError, match="cannot be saved in ~/.ssh"):
        resolve("~/via-link/r.json", **roots)
    (home / "outside").symlink_to("/etc")
    with pytest.raises(ValidationError, match="only be saved under"):
        resolve("~/outside/r.json", **roots)
    (home / "exists.json").write_text("keep me")
    (home / "link.json").symlink_to("/etc/passwd")
    (home / "dir.json").mkdir()
    for name, kind in (("exists.json", "a file"), ("link.json", "a symbolic link"), ("dir.json", "a directory")):
        with pytest.raises(ValidationError, match=f"already exists \\({kind}\\)"):
            resolve(f"~/{name}", **roots)
    assert (home / "exists.json").read_text() == "keep me"


def test_write_atomically(tmp_path):
    target = ExportTarget(tmp_path, "out.json")
    write_atomically(target, b"data")
    assert (tmp_path / "out.json").read_bytes() == b"data"
    st = os.lstat(tmp_path / "out.json")
    assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
    assert os.listdir(tmp_path) == ["out.json"]                                       # no temporary left
    with pytest.raises(FileExistsError):                                             # never overwrites
        write_atomically(target, b"other")
    assert (tmp_path / "out.json").read_bytes() == b"data" and os.listdir(tmp_path) == ["out.json"]


def test_write_refuses_a_symlinked_directory(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(OSError):
        write_atomically(ExportTarget(tmp_path / "link", "x.json"), b"data")
    assert os.listdir(tmp_path / "real") == []


def test_temporary_file_removed_when_link_fails(tmp_path, monkeypatch):
    def broken_link(*args, **kwargs):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(os, "link", broken_link)
    with pytest.raises(PermissionError):
        write_atomically(ExportTarget(tmp_path, "x.json"), b"data")
    assert os.listdir(tmp_path) == []


def test_temporary_file_already_gone(tmp_path, monkeypatch):
    real_unlink = os.unlink

    def unlink_twice(path, *, dir_fd=None):
        real_unlink(path, dir_fd=dir_fd)
        real_unlink(path, dir_fd=dir_fd)                  # the second call raises FileNotFoundError
    monkeypatch.setattr(os, "unlink", unlink_twice)
    write_atomically(ExportTarget(tmp_path, "x.json"), b"data")
    assert os.listdir(tmp_path) == ["x.json"]


# ---------------------------------------------------------------- export (audited)

@pytest.mark.parametrize("fmt", ["json", "csv", "md"])
def test_export_writes_audits_and_lists_the_report(full_reporter, db, home, fmt):
    result = full_reporter.export(full_reporter.parse("module:users"), fmt, f"~/report-{fmt}")
    assert result.path == Path(os.path.realpath(home)) / f"report-{fmt}.{fmt}" and result.rows == 3
    data = result.path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == result.sha256
    assert stat.S_IMODE(os.lstat(result.path).st_mode) == 0o600
    entry = full_reporter.audit.recent(1)[0]
    assert (entry["module"], entry["action"], entry["outcome"], entry["id"]) == ("audit", "audit.export", "success",
                                                                                result.audit_id)
    assert entry["target"] == str(result.path) and entry["is_privileged"] == 0
    details = json.loads(entry["details"])
    assert details == {"format": fmt, "filter": "module:users", "path": str(result.path), "rows": 3,
                       "bytes": len(data), "sha256": result.sha256}
    (report,) = ReportRepository(db).recent()
    assert (report["report_type"], report["format"], report["audit_id"], report["file_path"], report["sha256"]) == (
        "audit_activity", fmt, result.audit_id, str(result.path), result.sha256)
    assert json.loads(report["summary"])["rows"] == 3
    assert full_reporter.record(result.audit_id).reports[0]["sha256"] == result.sha256


def test_export_with_a_time_window_records_the_period(full_reporter, db):
    result = full_reporter.export(full_reporter.parse("since:24h"), "json", "windowed")
    (report,) = ReportRepository(db).recent()
    assert report["period_start"] == "2026-11-17T12:00:00.000Z" and report["period_end"] is None
    exported = json.loads(result.path.read_text())
    assert exported["summary"]["entries"] == 4                                       # not its own entry
    assert "audit.export" not in [e["action"] for e in exported["audit_entries"]]


def test_invalid_export_is_refused_before_anything_is_recorded(full_reporter):
    before = len(full_reporter.audit.recent())
    with pytest.raises(ValidationError):
        full_reporter.export(AuditFilter(), "json", "/etc/evil.json")
    assert len(full_reporter.audit.recent()) == before


def test_write_failure_is_audited_as_an_error(full_reporter, db, monkeypatch):
    def full_disk(target, data):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr("pyoctopus.services.reporting.write_atomically", full_disk)
    with pytest.raises(ExportError, match="No space left on device"):
        full_reporter.export(AuditFilter(), "csv", "nospace")
    entry = full_reporter.audit.recent(1)[0]
    assert (entry["action"], entry["outcome"]) == ("audit.export", "error") and "No space" in entry["message"]
    assert ReportRepository(db).recent() == []


def test_default_path_uses_the_reports_directory(reporter, tmp_path):
    assert reporter.default_path("md") == str(tmp_path / "reports" / default_filename("md", NOW))


def test_an_absolute_path_into_the_reports_directory_creates_it(roots, tmp_path):
    target = resolve(str(tmp_path / "reports" / "r.json"), **roots)
    assert target.name == "r.json" and (tmp_path / "reports").is_dir()
