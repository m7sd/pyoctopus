"""Stage 8.2: setting a password behind 'sudo -k' (re-authentication), and creating/deleting groups.

The fake account files, account_sim and FakeRunner stand in for the host: nothing on this machine is
read, run or changed. FakeRunner.run_reauthenticated records the interactive runs instead of starting them.
"""

import json

import pytest

from pyoctopus.core.results import Outcome
from pyoctopus.db.repositories import UserActivityRepository
from pyoctopus.services.account_policy import ProtectionPolicy
from pyoctopus.services.group_admin import GroupAdmin, GroupPlan, check_create, check_delete
from pyoctopus.services.reporting import user_text
from pyoctopus.services.user_admin import REAUTH_NOTE, AccountAdmin, AccountPlan
from tests.conftest import FAKE_GROUP


@pytest.fixture
def activity(db):
    return UserActivityRepository(db)


@pytest.fixture
def admin(fake_runner, audit, activity, account_reader, account_sim):
    sudo = [True]
    admin = AccountAdmin(fake_runner, audit, activity, account_reader, ProtectionPolicy(frozenset({"tester"})),
                         sudo_available=lambda: sudo[0], logged_in=lambda: frozenset(),
                         nss_exists=lambda name: False, path_exists=lambda path: False)
    admin.sudo = sudo
    return admin


def plan_of(outcome):
    assert outcome.plan is not None, outcome.decision.reasons
    return outcome.plan


def reasons(outcome):
    assert outcome.plan is None
    return " ".join(outcome.decision.reasons)


# ---------------------------------------------------------------- passwords

def test_password_plan(admin, fake_runner):
    plan = plan_of(admin.plan_password("alice"))
    assert plan.action == "password_set" and plan.argv == ("passwd", "--", "alice")
    assert plan.audit_command == ["sudo", "-k", "--", "passwd", "--", "alice"] and plan.target == "alice"
    assert plan.warnings[-1] == REAUTH_NOTE and "YOUR password" in REAUTH_NOTE
    assert fake_runner.interactive == []                                     # planning never runs passwd


def test_password_plan_warnings(admin, account_sim, account_files):
    account_sim["password"]["bob"] = "L"
    assert any("locked: setting a new one also unlocks it" in w for w in plan_of(admin.plan_password("bob")).warnings)
    account_sim["password"]["bob"] = "NP"
    assert any("has no password yet" in w for w in plan_of(admin.plan_password("bob")).warnings)
    account_sim["expires"]["bob"] = "Jan 02, 1970"
    assert any("disabled (expired)" in w for w in plan_of(admin.plan_password("bob")).warnings)
    own = plan_of(admin.plan_password("tester")).warnings
    assert any("your own account" in w for w in own) and any("is an administrator" in w for w in own)


@pytest.mark.parametrize("name, reason", [
    ("root", "root account is protected"), ("daemon", "system account"), ("nobody", "system account"),
    ("ghost", "not a local user"), ("Bad Name", "Invalid username"),
])
def test_password_refused_for_protected_or_unknown_accounts(admin, name, reason):
    assert reason in reasons(admin.plan_password(name))


def test_password_refused_without_sudo_or_reauthentication(admin, fake_runner):
    admin.sudo[0] = False
    assert "press 'a'" in reasons(admin.plan_password("alice"))
    admin.sudo[0] = True
    fake_runner.reauth_required = False
    text = reasons(admin.plan_password("alice"))
    assert "cannot confirm it is you" in text and "NOPASSWD" in text and "sudo passwd -- alice" in text
    fake_runner.reauth_required = None
    assert "Could not check whether sudo will ask" in reasons(admin.plan_password("alice"))


def test_password_refused_when_the_state_cannot_be_read(admin, fake_runner, account_sim):
    original = fake_runner.run

    def failing(argv, **kwargs):
        if list(argv) == ["passwd", "--status", "--all"]:
            from pyoctopus.core.results import CommandResult
            return CommandResult(("sudo", "-n", "--", *argv), 1, "", "passwd: denied", 1, Outcome.FAILURE, True)
        return original(argv, **kwargs)
    fake_runner.run = failing
    assert "could not be read" in reasons(admin.plan_password("alice"))


def test_password_set_end_to_end(admin, fake_runner, audit, activity, account_sim):
    account_sim["password"]["alice"] = "NP"
    result = admin.execute(plan_of(admin.plan_password("alice")))
    assert result.ok and result.message == "user.password_set alice: done."
    assert fake_runner.interactive == [("passwd", "--", "alice")] and account_sim["password"]["alice"] == "P"
    entry = audit.recent(1)[0]
    assert (entry["module"], entry["action"], entry["outcome"], entry["target"]) == (
        "users", "user.password_set", "success", "alice")
    assert json.loads(entry["command"]) == ["sudo", "-k", "--", "passwd", "--", "alice"]
    assert json.loads(entry["details"]) == {"verification": {"password": "P", "error": None}}
    assert entry["is_privileged"] == 1
    (row,) = activity.for_user("alice")
    assert row["operation"] == "password_set" and row["audit_id"] == entry["id"]


@pytest.mark.parametrize("code, outcome, expected", [
    (1, Outcome.FAILURE, "a wrong sudo password, new passwords that did not match"),
    (None, Outcome.CANCELLED, "Interrupted at the prompt"),
    (None, Outcome.TIMEOUT, "Nobody answered the prompts in time"),
])
def test_password_set_failures_are_not_retried(admin, fake_runner, audit, account_sim, code, outcome, expected):
    fake_runner.reauth_result = (code, outcome)
    result = admin.execute(plan_of(admin.plan_password("alice")))
    assert not result.ok and result.outcome is outcome and expected in result.message
    assert len(fake_runner.interactive) == 1 and audit.recent(1)[0]["outcome"] == outcome.value


def test_password_set_unverified(admin, fake_runner, account_sim):
    fake_runner.on_reauth = lambda argv: None                         # passwd "succeeds" but nothing changes
    account_sim["password"]["alice"] = "L"
    result = admin.execute(plan_of(admin.plan_password("alice")))
    assert result.ok and "verification found the password state is L" in result.message


def test_password_set_verification_unavailable(admin, fake_runner, account_sim):
    plan = plan_of(admin.plan_password("alice"))
    original = fake_runner.run

    def flaky(argv, **kwargs):                                        # planned already; now the read fails
        if list(argv) == ["passwd", "--status", "--all"]:
            from pyoctopus.core.results import CommandResult
            return CommandResult(tuple(argv), 1, "", "denied", 1, Outcome.FAILURE, True)
        return original(argv, **kwargs)
    fake_runner.run = flaky
    result = admin.execute(plan)
    assert result.ok and "could not be verified" in result.message


def test_password_rechecked_at_execution(admin, fake_runner, audit):
    plan = plan_of(admin.plan_password("alice"))
    fake_runner.reauth_required = False                              # e.g. a NOPASSWD rule appeared
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and "cannot confirm it is you" in result.message
    assert fake_runner.interactive == [] and audit.recent(1)[0]["outcome"] == "denied"
    fake_runner.reauth_required = True
    admin.sudo[0] = False
    assert admin.execute(plan).outcome is Outcome.DENIED and fake_runner.interactive == []


def test_password_cancel_is_audited_without_secrets(admin, audit, activity):
    admin.record_cancelled(plan_of(admin.plan_password("alice")))
    entry = audit.recent(1)[0]
    assert (entry["action"], entry["outcome"]) == ("user.password_set", "cancelled")
    assert json.loads(entry["command"]) == ["sudo", "-k", "--", "passwd", "--", "alice"]
    assert activity.for_user("alice")[0]["operation"] == "password_set"


def test_password_plan_rejects_other_fields():
    with pytest.raises(ValueError):
        AccountPlan("password_set", "alice", group="developers")


# ---------------------------------------------------------------- groups: policy

@pytest.fixture
def snapshot(account_reader):
    return account_reader.snapshot()


@pytest.mark.parametrize("name, reason", [
    ("developers", "already exists"), ("bob", "already exists"),              # bob's private group exists
    ("sudo", "reserved"), ("docker", "reserved"), ("systemd-x", "reserved"), ("_x", "reserved"),
    ("wheel", "reserved"),
])
def test_create_refusals(snapshot, name, reason):
    decision = check_create(name, snapshot, lambda n: False)
    assert not decision.allowed and reason in decision.reasons[0]


def test_create_checks(snapshot, account_files, account_reader):
    assert "system group database" in check_create("ldapgroup", snapshot, lambda n: n == "ldapgroup").reasons[0]
    ok = check_create("web", snapshot, lambda n: False)
    assert ok.allowed and "next free GID between 1000 and 60000" in ok.warnings[0]
    account_files["passwd"].write_text(account_files["passwd"].read_text() + "solo:x:1500:1000::/home/solo:/bin/sh\n")
    assert "the name of a user" in check_create("solo", account_reader.snapshot(), lambda n: False).reasons[0]
    account_files["group"].unlink()
    assert "incomplete" in check_create("web", account_reader.snapshot(), lambda n: False).reasons[0]


@pytest.mark.parametrize("name, reason", [
    ("nonexistent", "not a local group"), ("sudo", "protected system group"), ("docker", "protected system group"),
    ("root", "protected system group"), ("nogroup", "protected system group"),
    ("alice", "primary group of alice"), ("tester", "primary group of tester"),
])
def test_delete_refusals(snapshot, name, reason):
    decision = check_delete(name, snapshot)
    assert not decision.allowed and reason in decision.reasons[0]


def test_delete_checks(snapshot, account_files, account_reader):
    ok = check_delete("developers", snapshot)
    assert ok.allowed and "Members who lose this group: alice, bob" in ok.warnings[0]
    assert "GID 1010 keep that number" in ok.warnings[-1]
    assert "changed since it was shown" in check_delete("developers", snapshot, confirmed_gid=999).reasons[0]
    account_files["group"].write_text(FAKE_GROUP + "netops:x:500:\nempty:x:1200:\n")
    snap = account_reader.snapshot()
    assert "system group" in check_delete("netops", snap).reasons[0]
    lone = check_delete("empty", snap)
    assert lone.allowed and len(lone.warnings) == 1
    account_files["passwd"].unlink()
    assert "incomplete" in check_delete("empty", account_reader.snapshot()).reasons[0]


# ---------------------------------------------------------------- groups: plans and execution

@pytest.fixture
def groups(fake_runner, audit, activity, account_reader, account_sim):
    sudo = [True]
    admin = GroupAdmin(fake_runner, audit, activity, account_reader, sudo_available=lambda: sudo[0],
                       nss_exists=lambda name: False)
    admin.sudo = sudo
    return admin


def group_rows(db):
    return db.query("SELECT username, operation, group_name, audit_id FROM user_activity ORDER BY id")


def test_create_group_end_to_end(groups, account_sim, audit, db, account_reader):
    plan = plan_of(groups.plan_create(" web "))
    assert plan.argv == ("groupadd", "--", "web")
    assert plan.audit_command == ["sudo", "-n", "--", "groupadd", "--", "web"]
    assert not plan.typed_confirmation and plan.audit_action == "group.create"
    result = groups.execute(plan)
    assert result.ok and result.message == "group.create web: done (GID 1012)."
    assert account_reader.snapshot().group("web").gid == 1012 and account_sim["calls"] == [("groupadd", "--", "web")]
    entry = audit.recent(1)[0]
    assert (entry["module"], entry["action"], entry["outcome"], entry["target"]) == (
        "users", "group.create", "success", "web")
    assert json.loads(entry["command"]) == ["sudo", "-n", "--", "groupadd", "--", "web"]
    assert json.loads(entry["details"]) == {"verification": {"exists": True, "gid": 1012}}
    assert group_rows(db) == [{"username": None, "operation": "group_create", "group_name": "web",
                               "audit_id": entry["id"]}]
    assert "already exists" in reasons(groups.plan_create("web"))


def test_delete_group_end_to_end(groups, account_sim, audit, account_reader):
    plan = plan_of(groups.plan_delete("developers"))
    assert plan.argv == ("groupdel", "--", "developers") and plan.typed_confirmation and plan.gid == 1010
    assert plan.members == ("alice", "bob") and plan.audit_action == "group.delete"
    result = groups.execute(plan)
    assert result.ok and result.message == "group.delete developers: done."
    assert account_reader.snapshot().group("developers") is None
    entry = audit.recent(1)[0]
    details = json.loads(entry["details"])
    assert details == {"gid": 1010, "members": ["alice", "bob"], "verification": {"exists": False, "gid": None}}


def test_group_plans_need_sudo_and_valid_names(groups):
    assert "group name" in reasons(groups.plan_create("Bad Name")).lower()
    groups.sudo[0] = False
    assert "press 'a'" in reasons(groups.plan_create("web"))
    assert "press 'a'" in reasons(groups.plan_delete("developers"))


def test_group_execution_rechecks(groups, account_sim, audit, account_files):
    plan = plan_of(groups.plan_delete("developers"))
    text = account_files["group"].read_text()
    account_files["group"].write_text(text.replace("developers:x:1010:", "developers:x:1099:"))
    result = groups.execute(plan)
    assert result.outcome is Outcome.DENIED and "changed since it was shown" in result.message
    assert account_sim["calls"] == []
    plan = plan_of(groups.plan_create("web"))
    groups.sudo[0] = False
    assert groups.execute(plan).outcome is Outcome.DENIED and account_sim["calls"] == []
    assert [e["outcome"] for e in audit.recent(2)] == ["denied", "denied"]


def test_group_failures_and_unverified_results(groups, account_sim, monkeypatch):
    account_sim["fail"]["groupadd"] = (10, "groupadd: cannot lock /etc/group; try again later.", Outcome.FAILURE)
    result = groups.execute(plan_of(groups.plan_create("web")))
    assert not result.ok and "cannot lock /etc/group" in result.message
    assert "unchanged. Nothing was retried" in result.message
    account_sim["fail"] = {}
    monkeypatch.setattr(groups.reader, "snapshot", _without_new_group(groups.reader.snapshot, "web"))
    result = groups.execute(plan_of(groups.plan_create("web")))
    assert result.ok and "verification found the group does not exist" in result.message


def _without_new_group(real_snapshot, name):
    from dataclasses import replace

    def snapshot():
        snap = real_snapshot()
        return replace(snap, groups=tuple(g for g in snap.groups if g.name != name))
    return snapshot


def test_group_failure_after_a_partial_change(groups, account_sim, fake_runner, account_files):
    plan = plan_of(groups.plan_delete("developers"))
    original = fake_runner.run

    def delete_then_fail(argv, **kwargs):
        if argv[0] == "groupdel":
            original(argv, **kwargs)
            from pyoctopus.core.results import CommandResult
            return CommandResult(("sudo", "-n", "--", *argv), 10, "", "groupdel: warning", 1, Outcome.FAILURE, True)
        return original(argv, **kwargs)
    fake_runner.run = delete_then_fail
    result = groups.execute(plan)
    assert not result.ok and "nevertheless changed" in result.message


def test_group_cancel_and_corrupted_plan(groups, audit, db, monkeypatch):
    groups.record_cancelled(plan_of(groups.plan_create("web")))
    entry = audit.recent(1)[0]
    assert (entry["action"], entry["outcome"]) == ("group.create", "cancelled")
    assert group_rows(db)[-1]["operation"] == "group_create" and group_rows(db)[-1]["username"] is None
    plan = plan_of(groups.plan_create("web"))
    monkeypatch.setattr(GroupPlan, "argv", property(lambda self: ("groupadd", "--", "sudo")))
    result = groups.execute(plan)
    assert result.outcome is Outcome.ERROR and "cannot be created" in result.message
    with pytest.raises(ValueError):
        GroupPlan("group_rename", "web")


def test_group_rows_in_reports():
    assert user_text({"username": None, "operation": "group_create", "group_name": "web"}) == "group_create web"
    assert user_text({"username": None, "operation": "group_delete", "group_name": None}) == "group_delete"
    assert user_text({"username": "alice", "operation": "password_set", "group_name": None}) == "password_set alice"


def test_nss_group_lookup(monkeypatch):
    from pyoctopus.services import group_admin

    def getgrnam(name):
        if name != "real":
            raise KeyError(name)
    monkeypatch.setattr(group_admin.grp, "getgrnam", getgrnam)
    assert group_admin.nss_group_exists("real") and not group_admin.nss_group_exists("other")
