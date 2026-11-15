"""ProcessTerminator tests. Only FakeProcess objects are signalled; no real process is touched."""

import json

import pytest

from pyoctopus.core.errors import ValidationError
from pyoctopus.core.results import Outcome
from pyoctopus.services.monitoring import ProcessTerminator

OWN_PID, OWN_UID = 999, 1000
KILL_ARGV = ("kill", "-s", "TERM", "4321")


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def terminator(fake_runner, audit, fake_ps, clock):
    fake_ps.add_process(OWN_PID, name="pyoctopus", parents=(800, 1))
    fake_ps.add_process(800, name="bash", create_time=900.0)
    return ProcessTerminator(fake_runner, audit, ps=fake_ps, own_pid=OWN_PID, own_uid=OWN_UID,
                             sleep=clock.sleep, clock=clock)


@pytest.fixture
def own_proc(fake_ps):
    return fake_ps.add_process(1234, name="sleep", uid=OWN_UID, create_time=5000.0)


@pytest.fixture
def other_proc(fake_ps):
    return fake_ps.add_process(4321, name="nginx", username="www-data", uid=33, create_time=6000.0)


def last_audit(audit):
    return audit.recent(1)[0]


# ---- prepare: validation and identity

@pytest.mark.parametrize("pid", ["abc", "0", "-1", "1; reboot", "", "４２"])
def test_invalid_pid_rejected(terminator, pid):
    with pytest.raises(ValidationError):
        terminator.prepare(pid, 1.0)


def test_pid_1_refused(terminator):
    with pytest.raises(ValidationError, match="PID 1"):
        terminator.prepare(1, 10.0)


def test_own_pid_refused(terminator):
    with pytest.raises(ValidationError, match="PyOctopus itself"):
        terminator.prepare(OWN_PID, 1000.0)


def test_vanished_process(terminator):
    with pytest.raises(ValidationError, match="no longer exists"):
        terminator.prepare(7777, 1.0)


def test_pid_reuse_detected_by_start_time(terminator, own_proc):
    with pytest.raises(ValidationError, match="different process"):
        terminator.prepare(1234, 4999.0)


def test_unknown_start_time_refused(terminator, own_proc):
    with pytest.raises(ValidationError, match="start time is unknown"):
        terminator.prepare(1234, None)


def test_kernel_thread_refused(terminator, fake_ps):
    fake_ps.add_process(55, name="kworker/0:1", ppid=2, uid=0, create_time=20.0)
    with pytest.raises(ValidationError, match="kernel thread"):
        terminator.prepare(55, 20.0)


def test_own_process_uses_psutil_without_command(terminator, own_proc):
    plan = terminator.prepare(1234, 5000.0)
    assert plan.method == "psutil" and plan.command is None
    assert plan.name == "sleep" and plan.warnings == ()


def test_other_users_process_uses_fixed_kill_template(terminator, other_proc):
    plan = terminator.prepare("4321", 6000.0)
    assert plan.method == "sudo"
    assert plan.command == KILL_ARGV


def test_root_uses_psutil_for_everyone(fake_runner, audit, fake_ps, other_proc):
    terminator = ProcessTerminator(fake_runner, audit, ps=fake_ps, own_pid=OWN_PID, own_uid=0)
    assert terminator.prepare(4321, 6000.0).method == "psutil"


def test_parent_shell_gets_a_warning(terminator):
    plan = terminator.prepare(800, 900.0)
    assert "parent of PyOctopus" in plan.warnings[0]


def test_kill_command_validates_pid():
    assert ProcessTerminator.kill_command(42) == ("kill", "-s", "TERM", "42")
    with pytest.raises(ValidationError):
        ProcessTerminator.kill_command("42 43")


# ---- terminate: psutil method

def test_psutil_terminate_success_is_verified(terminator, own_proc, audit, fake_runner):
    result = terminator.terminate(terminator.prepare(1234, 5000.0))
    assert result.ok and result.outcome is Outcome.SUCCESS
    assert own_proc.terminate_calls == 1
    assert fake_runner.calls == []
    row = last_audit(audit)
    assert row["module"] == "monitoring" and row["action"] == "process.terminate"
    assert row["target"] == "1234 (sleep)" and row["outcome"] == "success"
    assert row["is_privileged"] == 0 and row["command"] is None
    assert json.loads(row["details"])["final_state"] == "exited"
    assert result.audit_id == row["id"]


def test_process_ignoring_sigterm_is_not_reported_as_success(terminator, own_proc, audit, clock):
    own_proc.on_terminate = "ignore"
    result = terminator.terminate(terminator.prepare(1234, 5000.0))
    assert not result.ok and result.outcome is Outcome.FAILURE
    assert "still running" in result.message
    assert clock.now >= 3.0                     # waited the full verification window (fake clock)
    assert last_audit(audit)["outcome"] == "failure"


def test_zombie_counts_as_exited(terminator, own_proc):
    own_proc.on_terminate = "zombie"
    assert terminator.terminate(terminator.prepare(1234, 5000.0)).ok


def test_permission_denied(terminator, own_proc, audit):
    own_proc.on_terminate = "denied"
    result = terminator.terminate(terminator.prepare(1234, 5000.0))
    assert result.outcome is Outcome.DENIED
    assert last_audit(audit)["outcome"] == "denied"


def test_process_vanishing_at_signal_time(terminator, own_proc, audit):
    own_proc.on_terminate = "vanish"
    result = terminator.terminate(terminator.prepare(1234, 5000.0))
    assert not result.ok and "exited just before" in result.message
    assert last_audit(audit)["outcome"] == "failure"


def test_process_exit_between_confirmation_and_signal(terminator, own_proc, audit):
    plan = terminator.prepare(1234, 5000.0)
    own_proc.gone = True
    result = terminator.terminate(plan)
    assert not result.ok and "No signal was sent" in result.message
    assert own_proc.terminate_calls == 0
    assert last_audit(audit)["outcome"] == "failure"


def test_pid_reused_between_confirmation_and_signal(terminator, own_proc, fake_ps):
    plan = terminator.prepare(1234, 5000.0)
    del fake_ps.procs[1234]
    impostor = fake_ps.add_process(1234, name="sleep", uid=OWN_UID, create_time=7000.0)
    result = terminator.terminate(plan)
    assert not result.ok and impostor.terminate_calls == 0


def test_unverifiable_final_state_is_error_not_success(terminator, own_proc, audit):
    own_proc.on_terminate = "ignore"
    own_proc.status_denied = True
    result = terminator.terminate(terminator.prepare(1234, 5000.0))
    assert result.outcome is Outcome.ERROR and "could not be verified" in result.message
    assert last_audit(audit)["outcome"] == "error"


# ---- terminate: sudo method

def test_sudo_kill_success(terminator, other_proc, fake_runner, audit):
    def exits(*args, **kwargs):
        other_proc.gone = True
    fake_runner.script(KILL_ARGV)
    original_run = fake_runner.run

    def run(argv, **kwargs):
        result = original_run(argv, **kwargs)
        exits()
        return result
    fake_runner.run = run
    result = terminator.terminate(terminator.prepare(4321, 6000.0))
    assert result.ok
    assert fake_runner.calls == [(KILL_ARGV, True)]
    row = last_audit(audit)
    assert row["is_privileged"] == 1
    assert json.loads(row["command"]) == list(KILL_ARGV)


def test_sudo_refused(terminator, other_proc, fake_runner, audit):
    fake_runner.script(KILL_ARGV, returncode=1, stderr="sudo: interactive authentication is required",
                       outcome=Outcome.DENIED)
    result = terminator.terminate(terminator.prepare(4321, 6000.0))
    assert result.outcome is Outcome.DENIED and "not delivered" in result.message
    row = last_audit(audit)
    assert row["outcome"] == "denied" and json.loads(row["command"])[:3] == ["sudo", "-n", "--"]


def test_sudo_kill_failure(terminator, other_proc, fake_runner, audit):
    fake_runner.script(KILL_ARGV, returncode=1, stderr="kill: (4321): Operation not permitted",
                       outcome=Outcome.FAILURE)
    result = terminator.terminate(terminator.prepare(4321, 6000.0))
    assert result.outcome is Outcome.FAILURE and "Operation not permitted" in result.message


def test_sudo_kill_timeout_does_not_claim_success(terminator, other_proc, fake_runner, audit):
    fake_runner.script(KILL_ARGV, returncode=None, stderr="Command timed out after 10 seconds",
                       outcome=Outcome.TIMEOUT)
    other_proc.gone = False
    result = terminator.terminate(terminator.prepare(4321, 6000.0))
    assert not result.ok and result.outcome is Outcome.TIMEOUT
    assert "unconfirmed" in result.message and "still running" in result.message
    assert last_audit(audit)["outcome"] == "timeout"


# ---- audit interaction

def test_cancelled_confirmation_is_audited(terminator, own_proc, audit):
    plan = terminator.prepare(1234, 5000.0)
    terminator.record_cancelled(plan)
    row = last_audit(audit)
    assert row["outcome"] == "cancelled" and row["target"] == "1234 (sleep)"
    assert own_proc.terminate_calls == 0


def test_audit_insert_failure_means_nothing_is_executed(terminator, own_proc, db):
    plan = terminator.prepare(1234, 5000.0)
    db.connection.execute("CREATE TRIGGER block BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT, 'full'); END")
    db.connection.commit()
    result = terminator.terminate(plan)
    assert not result.ok and result.message.startswith("Not executed")
    assert own_proc.terminate_calls == 0


def test_audit_update_failure_after_signal_is_reported_honestly(terminator, own_proc, db):
    plan = terminator.prepare(1234, 5000.0)
    db.connection.execute("CREATE TRIGGER block BEFORE UPDATE ON audit_logs BEGIN SELECT RAISE(ABORT, 'full'); END")
    db.connection.commit()
    result = terminator.terminate(plan)
    assert own_proc.terminate_calls == 1
    assert not result.ok
    assert "exited after SIGTERM" in result.message
    assert "audit record could not be completed" in result.message
    assert db.query("SELECT outcome FROM audit_logs")[-1]["outcome"] == "pending"


def test_system_account_process_gets_a_warning(terminator, other_proc, fake_ps):
    plan = terminator.prepare(4321, 6000.0)
    assert any("system account 'www-data'" in w for w in plan.warnings)
    fake_ps.add_process(4400, name="sleep", username="nobody", uid=65534, create_time=4400.0)
    assert any("system account" in w for w in terminator.prepare(4400, 4400.0).warnings)


def test_human_account_process_has_no_system_warning(terminator, fake_ps):
    fake_ps.add_process(4500, name="vim", username="bob", uid=1001, create_time=4500.0)
    assert not any("system account" in w for w in terminator.prepare(4500, 4500.0).warnings)
