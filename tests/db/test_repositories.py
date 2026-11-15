import json

from pyoctopus.db.repositories import (
    AuditRepository,
    FirewallActionRepository,
    ReportRepository,
    SecurityEventRepository,
    SystemEventRepository,
    UserActivityRepository,
)


def new_audit(db, module="firewall", started_at="2026-10-19T10:00:00.000Z"):
    return AuditRepository(db).insert_pending(started_at=started_at, actor="tester", module=module,
                                              action="x", target=None, command=["ufw", "status"],
                                              is_privileged=True, details={"k": 1})


def test_audit_insert_and_finish(db):
    repo = AuditRepository(db)
    audit_id = new_audit(db)
    row = repo.get(audit_id)
    assert row["outcome"] == "pending"
    assert json.loads(row["command"]) == ["ufw", "status"]
    assert row["is_privileged"] == 1
    repo.finish(audit_id, finished_at="2026-10-19T10:00:01.000Z", outcome="success", return_code=0, message=None)
    row = repo.get(audit_id)
    assert row["outcome"] == "success" and row["return_code"] == 0 and row["finished_at"]


def test_audit_recent_filters_and_orders(db):
    repo = AuditRepository(db)
    first = new_audit(db, module="users", started_at="2026-10-19T09:00:00.000Z")
    second = new_audit(db, module="firewall", started_at="2026-10-19T11:00:00.000Z")
    assert [r["id"] for r in repo.recent()] == [second, first]
    assert [r["id"] for r in repo.recent(module="users")] == [first]
    assert repo.recent(outcome="success") == []


def test_cascade_delete_removes_domain_rows(db):
    audit_id = new_audit(db)
    FirewallActionRepository(db).add(audit_id=audit_id, operation="allow", port=22, protocol="tcp")
    UserActivityRepository(db).add(audit_id=audit_id, username="alice", operation="lock")
    db.execute("DELETE FROM audit_logs WHERE id = ?", (audit_id,))
    assert FirewallActionRepository(db).for_audit(audit_id) == []
    assert UserActivityRepository(db).for_user("alice") == []


def test_user_activity_joins_audit_outcome(db):
    audit_id = new_audit(db, module="users")
    UserActivityRepository(db).add(audit_id=audit_id, username="alice", operation="group_add", group_name="dev")
    rows = UserActivityRepository(db).for_user("alice")
    assert rows[0]["group_name"] == "dev" and rows[0]["outcome"] == "pending"


def test_security_event_fingerprint_deduplicates(db):
    repo = SecurityEventRepository(db)
    first = repo.add(source="journal", event_type="ssh_failed_password", severity="low",
                     src_ip="203.0.113.5", fingerprint="abc")
    duplicate = repo.add(source="journal", event_type="ssh_failed_password", severity="low",
                         src_ip="203.0.113.5", fingerprint="abc")
    assert first is not None and duplicate is None
    assert len(repo.recent()) == 1


def test_system_events_and_reports(db):
    SystemEventRepository(db).add(event_type="app_start", severity="info", metrics={"cpu": 3.5})
    assert json.loads(SystemEventRepository(db).recent()[0]["metrics"]) == {"cpu": 3.5}
    audit_id = new_audit(db, module="audit")
    ReportRepository(db).add(report_type="audit_activity", format="md", audit_id=audit_id, sha256="00")
    db.execute("DELETE FROM audit_logs WHERE id = ?", (audit_id,))
    assert ReportRepository(db).recent()[0]["audit_id"] is None
