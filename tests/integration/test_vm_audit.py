"""Audit & Reporting (Stage 8.1) on the VM. Run ONLY on the isolated VM.

The real PyOctopus database is never opened for writing: it is copied with SQLite's backup API from a
read-only connection (mode=ro) into tmp_path, and the copy is searched and exported. Reports are
written under tmp_path only. No host configuration is read or changed.
"""

import csv
import hashlib
import json
import os
import sqlite3
import stat

import pytest

from pyoctopus.config import Settings
from pyoctopus.core.runner import CommandRunner
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import migrate
from pyoctopus.services.audit import AuditService
from pyoctopus.services.reporting import AuditReporter

pytestmark = pytest.mark.vm


@pytest.fixture
def real_copy(tmp_path):
    source = Settings.from_environment().db_path
    if not source.exists():
        pytest.skip(f"{source} does not exist yet: run PyOctopus once on the VM first")
    before = (source.stat().st_size, source.stat().st_mtime_ns)
    copy = tmp_path / "copy.db"
    with sqlite3.connect(f"file:{source}?mode=ro", uri=True) as src, sqlite3.connect(copy) as dst:
        src.backup(dst)
    src.close()
    dst.close()
    db = Database(copy)
    migrate(db)                                   # a no-op unless the copy is older than this code
    yield db, source, before
    db.close()


def test_search_and_export_a_copy_of_the_real_audit_trail(real_copy, tmp_path):
    db, source, before = real_copy
    home = tmp_path / "home"
    home.mkdir()
    audit = AuditService(db, actor="vm-test")
    reporter = AuditReporter(db, audit, tmp_path / "reports", "vm", home=home, temp_dirs=(tmp_path,))
    page = reporter.page()
    count = db.query("SELECT COUNT(*) AS n FROM audit_logs")[0]["n"]
    assert page.total == count and page.matching == count and sum(page.counts.values()) == count
    started = [r.entry["started_at"] for r in page.records]
    assert started == sorted(started, reverse=True)
    for fmt in ("json", "csv", "md"):
        result = reporter.export(reporter.parse(""), fmt, f"~/real.{fmt}")
        data = result.path.read_bytes()
        assert hashlib.sha256(data).hexdigest() == result.sha256
        assert stat.S_IMODE(os.lstat(result.path).st_mode) == 0o600 and str(result.path).startswith(str(tmp_path))
    assert json.loads((home / "real.json").read_text())["summary"]["total_in_database"] == count
    assert len(list(csv.reader((home / "real.csv").open()))) >= count + 1
    assert (source.stat().st_size, source.stat().st_mtime_ns) == before          # the real database is untouched


def test_a_real_command_is_searchable(tmp_path):
    db = Database(tmp_path / "audit.db")
    migrate(db)
    audit = AuditService(db, actor="vm-test")
    runner = CommandRunner()
    with audit.record(module="system", action="vm.noop", command=["true"]) as entry:
        entry.finish(runner.run(["true"]))
    reporter = AuditReporter(db, audit, tmp_path / "reports", "vm", home=tmp_path)
    (record,) = reporter.page(reporter.parse("vm.noop outcome:success since:10m")).records
    assert record.entry["return_code"] == 0 and record.command[-1] == "true"
    db.close()
