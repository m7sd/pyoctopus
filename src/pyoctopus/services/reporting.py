"""Audit & Reporting (module 7, Stage 8.1): search the audit trail and export reports.

Searching
    ``parse_query`` turns the view's filter text into an ``AuditFilter``. Free words must all match
    (case-insensitive) one of: module, action, target, actor, outcome, command, message, details, or a
    linked firewall_actions / user_activity row. Tokens narrow further: ``module:users``,
    ``outcome:denied`` (``failed`` means ``failure``), ``since:24h`` / ``since:7d`` / ``since:30m`` /
    ``since:2026-11-01`` and ``until:2026-11-18`` (a whole local day). Everything is done in SQL with
    bound parameters; linked rows are fetched for the returned entries only.

Reports
    One report combines the filtered audit trail (with linked rows), the outcome counts, the latest
    security scan of this session (FAIL/WARN findings), security events and system alerts of the same
    period. It is serialised deterministically as JSON (sorted keys), CSV (one row per audit entry,
    with spreadsheet formula injection neutralised) or Markdown.

Exporting
    ``resolve_export_path`` accepts a file name (saved in the reports directory) or a path under the
    home directory, /tmp or the reports directory; it refuses '..', symbolic links, existing files,
    ~/.ssh and ~/.gnupg, a wrong extension and control characters. ``export`` writes the file
    atomically and without a shell: a private temporary file (0600, O_EXCL, O_NOFOLLOW) in the same
    directory, opened relative to a directory descriptor, fsync'ed, then hard-linked to the final
    name (which fails rather than overwrite a file that appeared meanwhile). Every export is audited
    as ``audit.export`` and listed in the reports table with its SHA-256.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import secrets
import shlex
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pyoctopus.core.errors import ValidationError
from pyoctopus.core.results import Outcome
from pyoctopus.core.sanitize import sanitize
from pyoctopus.db.database import Database
from pyoctopus.db.repositories import ReportRepository
from pyoctopus.services.audit import MODULES, AuditService

OUTCOMES = ("success", "failure", "denied", "cancelled", "timeout", "error", "pending")
OUTCOME_ALIASES = {"failed": "failure", "fail": "failure", "ok": "success", "refused": "denied"}
FORMATS = {"json": ".json", "csv": ".csv", "md": ".md"}
FORMAT_NAMES = {"json": "JSON", "csv": "CSV", "md": "Markdown"}
VIEW_LIMIT = 500                 # rows shown in the view
EXPORT_LIMIT = 50_000            # rows in one report
SECTION_LIMIT = 50               # security events / system alerts in a report
PROTECTED_HOME_DIRS = (".ssh", ".gnupg")
_SINCE = re.compile(r"^(\d{1,5})([mhd])$")
_TEXT_COLUMNS = ("a.module", "a.action", "a.target", "a.actor", "a.outcome", "a.command", "a.message", "a.details")
_LINKED_TEXT = (
    "EXISTS (SELECT 1 FROM firewall_actions f WHERE f.audit_id = a.id AND "
    "(f.rule_text LIKE ? ESCAPE '\\' OR f.source LIKE ? ESCAPE '\\' OR f.operation LIKE ? ESCAPE '\\'))",
    "EXISTS (SELECT 1 FROM user_activity u WHERE u.audit_id = a.id AND "
    "(u.username LIKE ? ESCAPE '\\' OR u.group_name LIKE ? ESCAPE '\\' OR u.operation LIKE ? ESCAPE '\\'))",
)
_CSV_FORMULA = ("=", "+", "-", "@", "\t", "\r")
CSV_COLUMNS = ("id", "started_at", "finished_at", "actor", "module", "action", "target", "outcome", "return_code",
               "privileged", "command", "message", "details", "firewall_actions", "user_activity")


class ExportError(Exception):
    """The report could not be written (after validation); the attempt is audited."""


def _utc(moment: dt.datetime) -> str:
    """The stored timestamp format (UTC, millisecond precision, 'Z')."""
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# --------------------------------------------------------------------------- filtering

@dataclass(frozen=True)
class AuditFilter:
    words: tuple[str, ...] = ()
    module: str | None = None
    outcome: str | None = None
    since: str | None = None         # UTC ISO bound, inclusive
    until: str | None = None         # UTC ISO bound, exclusive
    text: str = ""                   # as typed, for display

    @property
    def active(self) -> bool:
        return bool(self.words or self.module or self.outcome or self.since or self.until)

    def describe(self) -> str:
        return self.text.strip() if self.active else "none"


def parse_query(text: str, now: dt.datetime) -> AuditFilter:
    """Filter text -> AuditFilter; raises ValidationError for an unknown module, outcome or date."""
    words, module, outcome, since, until = [], None, None, None, None
    for token in text.split():
        key, sep, value = token.partition(":")
        key, value = key.lower(), value.strip()
        if sep and key == "module" and value:
            module = value.lower()
            if module not in MODULES:
                raise ValidationError(f"Unknown module '{value}': use one of {', '.join(MODULES)}.")
        elif sep and key == "outcome" and value:
            outcome = OUTCOME_ALIASES.get(value.lower(), value.lower())
            if outcome not in OUTCOMES:
                raise ValidationError(f"Unknown outcome '{value}': use one of {', '.join(OUTCOMES)}.")
        elif sep and key == "since" and value:
            since = _since(value, now)
        elif sep and key == "until" and value:
            until = _utc(_local_day(value, now) + dt.timedelta(days=1))
        else:
            words.append(token)
    return AuditFilter(tuple(words), module, outcome, since, until, text)


def _since(value: str, now: dt.datetime) -> str:
    match = _SINCE.match(value.lower())
    if match:
        amount, unit = int(match.group(1)), {"m": "minutes", "h": "hours", "d": "days"}[match.group(2)]
        return _utc(now - dt.timedelta(**{unit: amount}))
    return _utc(_local_day(value, now))


def _local_day(value: str, now: dt.datetime) -> dt.datetime:
    try:
        day = dt.date.fromisoformat(value)
    except ValueError:
        raise ValidationError(f"Invalid time '{value}': use 30m, 24h, 7d or a date such as 2026-11-01.") from None
    return dt.datetime.combine(day, dt.time(), tzinfo=now.tzinfo)


def _like(word: str) -> str:
    escaped = word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _where(flt: AuditFilter) -> tuple[str, list[Any]]:
    clauses, params = [], []
    if flt.module:
        clauses.append("a.module = ?")
        params.append(flt.module)
    if flt.outcome:
        clauses.append("a.outcome = ?")
        params.append(flt.outcome)
    if flt.since:
        clauses.append("a.started_at >= ?")
        params.append(flt.since)
    if flt.until:
        clauses.append("a.started_at < ?")
        params.append(flt.until)
    for word in flt.words:
        pattern = _like(word)
        alternatives = [f"{column} LIKE ? ESCAPE '\\'" for column in _TEXT_COLUMNS] + list(_LINKED_TEXT)
        clauses.append("(" + " OR ".join(alternatives) + ")")
        params += [pattern] * (len(_TEXT_COLUMNS) + 6)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


# --------------------------------------------------------------------------- records

@dataclass(frozen=True)
class AuditRecord:
    entry: dict[str, Any]
    firewall: tuple[dict[str, Any], ...] = ()
    users: tuple[dict[str, Any], ...] = ()
    reports: tuple[dict[str, Any], ...] = ()

    @property
    def id(self) -> int:
        return self.entry["id"]

    @property
    def command(self) -> list[str] | None:
        return _loads(self.entry.get("command"))

    @property
    def details(self) -> Any:
        return _loads(self.entry.get("details"))

    def as_dict(self) -> dict[str, Any]:
        entry = dict(self.entry)
        entry["command"] = self.command
        entry["details"] = self.details
        entry["is_privileged"] = bool(entry.get("is_privileged"))
        return {**entry, "firewall_actions": [_strip(r) for r in self.firewall],
                "user_activity": [_strip(r) for r in self.users], "reports": [_strip(r) for r in self.reports]}


def _loads(text: str | None) -> Any:
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return text                              # never hide a malformed value


def _strip(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if k not in ("id", "audit_id")}


def command_text(command: Any) -> str:
    if isinstance(command, list):
        return shlex.join(str(part) for part in command)
    return "" if command is None else str(command)


def firewall_text(row: dict[str, Any]) -> str:
    return row.get("rule_text") or row["operation"]


def user_text(row: dict[str, Any]) -> str:
    if not row.get("username"):                                # group_create / group_delete rows
        return f"{row['operation']} {row.get('group_name') or ''}".strip()
    group = f" ({row['group_name']})" if row.get("group_name") else ""
    return f"{row['operation']} {row['username']}{group}"


@dataclass(frozen=True)
class AuditPage:
    records: tuple[AuditRecord, ...]
    counts: dict[str, int]               # by outcome, over every matching entry
    matching: int                        # entries matching the filter
    total: int                           # entries in the database
    filter: AuditFilter = AuditFilter()

    @property
    def truncated(self) -> bool:
        return self.matching > len(self.records)


# --------------------------------------------------------------------------- reports

@dataclass(frozen=True)
class Report:
    generated_at: str
    host: str
    actor: str
    filter: AuditFilter
    page: AuditPage
    posture: dict[str, Any] | None
    security_events: tuple[dict[str, Any], ...] = ()
    system_alerts: tuple[dict[str, Any], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "report": "PyOctopus audit and activity report",
            "generated_at": self.generated_at, "host": self.host, "generated_by": self.actor,
            "filter": {"text": self.filter.describe(), "module": self.filter.module, "outcome": self.filter.outcome,
                       "since": self.filter.since, "until": self.filter.until},
            "summary": {"entries": len(self.page.records), "matching": self.page.matching,
                        "total_in_database": self.page.total, "by_outcome": self.page.counts},
            "security_posture": self.posture,
            "security_events": [_strip_id(r) for r in self.security_events],
            "system_alerts": [{**_strip_id(r), "metrics": _loads(r.get("metrics"))} for r in self.system_alerts],
            "audit_entries": [r.as_dict() for r in self.page.records],
        }


def _strip_id(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if k != "id"}


def to_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n"


def _cell(value: Any) -> str:
    text = sanitize("" if value is None else value)
    return "'" + text if text.startswith(_CSV_FORMULA) else text


def to_csv(report: Report) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for record in report.page.records:
        e = record.entry
        details = record.details
        writer.writerow([_cell(v) for v in (
            e["id"], e["started_at"], e["finished_at"], e["actor"], e["module"], e["action"], e["target"],
            e["outcome"], e["return_code"], "yes" if e["is_privileged"] else "no", command_text(record.command),
            e["message"], json.dumps(details, sort_keys=True, ensure_ascii=False) if details is not None else "",
            "; ".join(firewall_text(r) for r in record.firewall), "; ".join(user_text(r) for r in record.users))])
    return out.getvalue()


def _md(value: Any) -> str:
    """One Markdown table cell: no control characters, pipes escaped, no line breaks."""
    return sanitize("" if value is None else value).replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`") \
        or "-"


def to_markdown(report: Report) -> str:
    page, lines = report.page, []
    lines += ["# PyOctopus audit and activity report", "",
              f"- Generated: {report.generated_at}", f"- Host: {_md(report.host)}",
              f"- Generated by: {_md(report.actor)}", f"- Filter: {_md(report.filter.describe())}",
              f"- Entries: {len(page.records)} of {page.matching} matching ({page.total} in the database)", "",
              "## Outcomes", "", "| Outcome | Entries |", "|---|---|"]
    lines += [f"| {outcome} | {count} |" for outcome, count in page.counts.items()]
    lines += ["", "## Security posture", ""]
    posture = report.posture
    if posture is None:
        lines.append("No security scan was run in this session (open Security, module 6, to scan).")
    else:
        lines += [f"- Scanned: {posture['finished']} ({'with' if posture['sudo'] else 'without'} sudo)",
                  f"- Result: {posture['summary']} · {posture['counts']['INFO']} info", ""]
        if posture["findings"]:
            lines += ["| Severity | Category | Check | Value | Recommended |", "|---|---|---|---|---|"]
            lines += [f"| {f['severity']} | {f['category']} | {_md(f['check'])} | {_md(f['value'])} | "
                      f"{_md(f['expected'])} |" for f in posture["findings"]]
        else:
            lines.append("No failed checks or warnings.")
    lines += ["", "## Security events", ""]
    if report.security_events:
        lines += ["| Detected | Severity | Type | Source IP | User | Count |", "|---|---|---|---|---|---|"]
        lines += [f"| {e['detected_at']} | {e['severity']} | {_md(e['event_type'])} | {_md(e['src_ip'])} | "
                  f"{_md(e['username'])} | {e['count']} |" for e in report.security_events]
    else:
        lines.append("None in this period.")
    lines += ["", "## System alerts", ""]
    if report.system_alerts:
        lines += ["| Time | Severity | Event | Message |", "|---|---|---|---|"]
        lines += [f"| {e['occurred_at']} | {e['severity']} | {_md(e['event_type'])} | {_md(e['message'])} |"
                  for e in report.system_alerts]
    else:
        lines.append("None in this period.")
    lines += ["", "## Audit trail", ""]
    if page.records:
        lines += ["| ID | Started (UTC) | Actor | Module | Action | Target | Outcome | Command | Linked |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for record in page.records:
            e = record.entry
            linked = "; ".join([*(firewall_text(r) for r in record.firewall), *(user_text(r) for r in record.users)])
            lines.append(f"| {e['id']} | {e['started_at']} | {_md(e['actor'])} | {e['module']} | {_md(e['action'])} | "
                         f"{_md(e['target'])} | {e['outcome']} | {_md(command_text(record.command))} | {_md(linked)} |")
    else:
        lines.append("No entries match the filter.")
    return "\n".join(lines) + "\n"


SERIALIZERS: dict[str, Callable[[Report], str]] = {"json": to_json, "csv": to_csv, "md": to_markdown}


# --------------------------------------------------------------------------- export paths

def default_filename(fmt: str, now: dt.datetime) -> str:
    return f"pyoctopus-report-{now.astimezone().strftime('%Y%m%d-%H%M%S')}{FORMATS[fmt]}"


@dataclass(frozen=True)
class ExportTarget:
    directory: Path                      # canonical (symbolic links resolved), exists
    name: str

    @property
    def path(self) -> Path:
        return self.directory / self.name


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def resolve_export_path(raw: str, fmt: str, *, reports_dir: Path, home: Path,
                        temp_dirs: Iterable[Path] = ("/tmp", tempfile.gettempdir())) -> ExportTarget:
    """Where to write a report; raises ValidationError. Creates reports_dir (0700) when it is used."""
    if fmt not in FORMATS:
        raise ValidationError(f"Unknown format '{fmt}': use json, csv or md.")
    text = raw.strip()
    if not text:
        raise ValidationError("Enter a file name or path.")
    if sanitize(text) != text:
        raise ValidationError("The path contains control characters.")
    if text.startswith("~"):
        if not (text == "~" or text.startswith("~/")):
            raise ValidationError("Only your own home directory (~/) can be used.")
        text = str(home) + text[1:]
    candidate = Path(text)
    if ".." in candidate.parts:
        raise ValidationError("'..' is not allowed in the path.")
    if not candidate.is_absolute():
        candidate = reports_dir / candidate
    if candidate.parent == reports_dir:
        reports_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = candidate.name
    if not name or name.startswith(".") or text.endswith("/"):
        raise ValidationError("Enter a file name, not a directory (hidden files are not allowed).")
    suffix = Path(name).suffix.lower()
    if not suffix:
        name += FORMATS[fmt]
    elif suffix != FORMATS[fmt]:
        raise ValidationError(f"A {FORMAT_NAMES[fmt]} report must end in {FORMATS[fmt]} (not {suffix}).")
    parent = candidate.parent
    if not parent.is_dir():
        raise ValidationError(f"The directory {parent} does not exist.")
    real_parent = Path(os.path.realpath(parent))
    roots = [Path(os.path.realpath(p)) for p in (home, reports_dir, *temp_dirs)]
    if not any(_within(real_parent, root) for root in roots):
        raise ValidationError(f"Reports can only be saved under your home directory, /tmp or {reports_dir}.")
    real_home = Path(os.path.realpath(home))
    if any(_within(real_parent, real_home / protected) for protected in PROTECTED_HOME_DIRS):
        raise ValidationError(f"Reports cannot be saved in ~/{real_parent.relative_to(real_home).parts[0]}.")
    final = real_parent / name
    if os.path.lexists(final):
        kind = "a symbolic link" if final.is_symlink() else "a file" if final.is_file() else "a directory"
        raise ValidationError(f"{final} already exists ({kind}); choose another name. Nothing is overwritten.")
    return ExportTarget(real_parent, name)


def write_atomically(target: ExportTarget, data: bytes) -> None:
    """Write via a private temporary file and a hard link; never follows links, never overwrites."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    dir_fd = os.open(target.directory, flags)
    temp = f".{target.name}.{secrets.token_hex(6)}.tmp"
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.link(temp, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
            os.fsync(dir_fd)
        finally:
            try:
                os.unlink(temp, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
    finally:
        os.close(dir_fd)


@dataclass(frozen=True)
class ExportResult:
    path: Path
    format: str
    rows: int
    sha256: str
    audit_id: int


# --------------------------------------------------------------------------- the service

@dataclass
class AuditReporter:
    db: Database
    audit: AuditService
    reports_dir: Path
    host: str
    posture: Callable[[], Any] = lambda: None          # the latest ScanResult of this session, or None
    home: Path = field(default_factory=Path.home)
    temp_dirs: tuple[Path, ...] = (Path("/tmp"), Path(tempfile.gettempdir()))
    now: Callable[[], dt.datetime] = lambda: dt.datetime.now().astimezone()

    # ---- reading

    def parse(self, text: str) -> AuditFilter:
        return parse_query(text, self.now())

    def page(self, flt: AuditFilter = AuditFilter(), limit: int = VIEW_LIMIT) -> AuditPage:
        where, params = _where(flt)
        rows = self.db.query(f"SELECT a.* FROM audit_logs a{where} ORDER BY a.started_at DESC, a.id DESC LIMIT ?",
                             (*params, limit))
        counts = {row["outcome"]: row["n"] for row in self.db.query(
            f"SELECT a.outcome, COUNT(*) AS n FROM audit_logs a{where} GROUP BY a.outcome", params)}
        total = self.db.query("SELECT COUNT(*) AS n FROM audit_logs")[0]["n"]
        ordered = {outcome: counts.get(outcome, 0) for outcome in OUTCOMES if counts.get(outcome) or
                   outcome in ("success", "denied", "failure", "cancelled", "error")}
        return AuditPage(self._hydrate(rows), ordered, sum(counts.values()), total, flt)

    def record(self, audit_id: int) -> AuditRecord | None:
        rows = self.db.query("SELECT * FROM audit_logs WHERE id = ?", (audit_id,))
        return self._hydrate(rows)[0] if rows else None

    def _hydrate(self, rows: list[dict[str, Any]]) -> tuple[AuditRecord, ...]:
        ids = [row["id"] for row in rows]
        linked: dict[str, dict[int, list[dict[str, Any]]]] = {}
        for table in ("firewall_actions", "user_activity", "reports"):
            by_id: dict[int, list[dict[str, Any]]] = {}
            for start in range(0, len(ids), 500):                 # stay below SQLite's variable limit
                chunk = ids[start:start + 500]
                marks = ", ".join("?" for _ in chunk)
                for row in self.db.query(f"SELECT * FROM {table} WHERE audit_id IN ({marks}) ORDER BY id", chunk):
                    by_id.setdefault(row["audit_id"], []).append(row)
            linked[table] = by_id
        return tuple(AuditRecord(row, tuple(linked["firewall_actions"].get(row["id"], ())),
                                 tuple(linked["user_activity"].get(row["id"], ())),
                                 tuple(linked["reports"].get(row["id"], ()))) for row in rows)

    # ---- reports

    def build(self, flt: AuditFilter = AuditFilter()) -> Report:
        page = self.page(flt, limit=EXPORT_LIMIT)
        bounds, params = [], []
        for column, op, value in (("{t}", ">=", flt.since), ("{t}", "<", flt.until)):
            if value:
                bounds.append(f"{column} {op} ?")
                params.append(value)
        where = " AND ".join(bounds)
        events = self.db.query(
            "SELECT * FROM security_events" + (f" WHERE {where.format(t='detected_at')}" if where else "")
            + " ORDER BY detected_at DESC, id DESC LIMIT ?", (*params, SECTION_LIMIT))
        alerts = self.db.query(
            "SELECT * FROM system_events WHERE severity IN ('warning', 'error') AND event_type != 'preflight'"
            + (f" AND {where.format(t='occurred_at')}" if where else "")
            + " ORDER BY occurred_at DESC, id DESC LIMIT ?", (*params, SECTION_LIMIT))
        return Report(_utc(self.now()), self.host, self.audit.actor, flt, page, self._posture(),
                      tuple(events), tuple(alerts))

    def _posture(self) -> dict[str, Any] | None:
        scan = self.posture()
        if scan is None:
            return None
        return {"finished": scan.finished, "sudo": scan.sudo, "summary": scan.summary, "counts": scan.counts,
                "notes": list(scan.notes),
                "findings": [{"id": f.id, "severity": f.severity, "category": f.category, "check": f.check,
                              "value": f.value, "expected": f.expected, "remediation": f.remediation}
                             for f in scan.findings if f.severity in ("FAIL", "WARN")]}

    def default_path(self, fmt: str) -> str:
        return str(self.reports_dir / default_filename(fmt, self.now()))

    def resolve(self, raw: str, fmt: str) -> ExportTarget:
        return resolve_export_path(raw, fmt, reports_dir=self.reports_dir, home=self.home, temp_dirs=self.temp_dirs)

    def export(self, flt: AuditFilter, fmt: str, raw_path: str) -> ExportResult:
        """Validate (ValidationError, not audited: nothing was attempted), build, write and audit."""
        target = self.resolve(raw_path, fmt)
        report = self.build(flt)                 # before the audit entry, so it does not list itself
        data = SERIALIZERS[fmt](report).encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        details: dict[str, Any] = {"format": fmt, "filter": flt.describe(), "path": str(target.path),
                                   "rows": len(report.page.records), "bytes": len(data), "sha256": digest}
        with self.audit.record(module="audit", action="audit.export", target=str(target.path),
                               details=details) as entry:
            try:
                write_atomically(target, data)
            except OSError as exc:
                message = f"Could not write {target.path}: {exc.strerror or exc}"
                entry.finish_outcome(Outcome.ERROR, message, details=details)
                raise ExportError(message) from exc
            ReportRepository(self.db).add(report_type="audit_activity", format=fmt, audit_id=entry.id,
                                          period_start=flt.since, period_end=flt.until, file_path=str(target.path),
                                          summary={"rows": len(report.page.records), "by_outcome": report.page.counts},
                                          sha256=digest)
            entry.finish_outcome(Outcome.SUCCESS, f"{FORMAT_NAMES[fmt]} report with {len(report.page.records)} "
                                 f"entries saved to {target.path}", details=details)
        return ExportResult(target.path, fmt, len(report.page.records), digest, entry.id)
