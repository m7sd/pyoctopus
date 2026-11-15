import json

import pytest

from pyoctopus.core.results import CommandResult, Outcome


def result(outcome, returncode=0, stderr="", argv=("sudo", "-n", "--", "ufw", "enable")):
    return CommandResult(argv, returncode, "", stderr, 5, outcome, True)


def test_success_is_recorded_with_effective_command(audit):
    with audit.record(module="firewall", action="firewall.enable", command=["ufw", "enable"],
                      privileged=True) as entry:
        assert audit.repo.get(entry.id)["outcome"] == "pending"
        entry.finish(result(Outcome.SUCCESS))
    row = audit.repo.get(entry.id)
    assert row["outcome"] == "success"
    assert row["actor"] == "tester"
    assert json.loads(row["command"]) == ["sudo", "-n", "--", "ufw", "enable"]
    assert row["message"] is None


def test_failure_records_stderr_and_return_code(audit):
    with audit.record(module="users", action="user.create", target="alice") as entry:
        entry.finish(result(Outcome.FAILURE, returncode=9, stderr="useradd: user 'alice' already exists"))
    row = audit.repo.get(entry.id)
    assert row["outcome"] == "failure" and row["return_code"] == 9
    assert "already exists" in row["message"]


def test_exception_inside_block_is_recorded_as_error(audit):
    with pytest.raises(RuntimeError):
        with audit.record(module="services", action="service.restart") as entry:
            raise RuntimeError("boom")
    row = audit.repo.get(entry.id)
    assert row["outcome"] == "error" and "boom" in row["message"]


def test_block_without_outcome_is_error(audit):
    with audit.record(module="services", action="service.restart") as entry:
        pass
    assert audit.repo.get(entry.id)["outcome"] == "error"


def test_cancelled(audit):
    audit_id = audit.record_cancelled(module="users", action="user.delete", target="bob")
    row = audit.repo.get(audit_id)
    assert row["outcome"] == "cancelled" and row["target"] == "bob"


def test_entry_cannot_be_finished_twice(audit):
    with audit.record(module="users", action="x") as entry:
        entry.finish_outcome(Outcome.SUCCESS)
        with pytest.raises(RuntimeError):
            entry.finish_outcome(Outcome.FAILURE)


def test_pending_is_not_a_final_outcome(audit):
    with pytest.raises(ValueError):
        with audit.record(module="users", action="x") as entry:
            entry.finish_outcome(Outcome.PENDING)


def test_unknown_module_rejected(audit):
    with pytest.raises(ValueError):
        with audit.record(module="network", action="x"):
            pass


def test_long_message_truncated(audit):
    with audit.record(module="users", action="x") as entry:
        entry.finish(result(Outcome.FAILURE, returncode=1, stderr="e" * 5000))
    assert len(audit.repo.get(entry.id)["message"]) == 2000


def test_recent_filters(audit):
    audit.record_cancelled(module="users", action="a")
    with audit.record(module="firewall", action="b") as entry:
        entry.finish(result(Outcome.SUCCESS))
    assert [r["action"] for r in audit.recent(module="users")] == ["a"]
    assert [r["action"] for r in audit.recent(outcome="success")] == ["b"]
