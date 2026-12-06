"""The shared plan/execute path. FakeRunner and fake account files only: nothing is executed on the host."""

import json

import pytest

from pyoctopus.core.errors import CommandNotAllowed

from pyoctopus.core.command_rules import ARGUMENT_RULES
from pyoctopus.core.results import CommandResult, Outcome
from pyoctopus.db.repositories import UserActivityRepository
from pyoctopus.services.account_policy import ACTIONS, ProtectionPolicy
from pyoctopus.services.ssh_keys import helper_argv
from tests.conftest import ECDSA_FP, ECDSA_KEY, ED25519_FP, ED25519_KEY
from pyoctopus.services.user_admin import (
    AUDIT_ACTIONS,
    AccountAdmin,
    AccountPlan,
    AccountState,
    deletion_notes,
    group_choices,
    state_action_problem,
)

PW_STATUS = ["passwd", "--status", "--all"]
NEVER = "Account expires\t: never\n"


@pytest.fixture
def activity(db):
    return UserActivityRepository(db)


def make_admin(runner, audit, activity, account_reader, *, sudo=True, logged_in=frozenset(), homes=(),
               nss=("ldapuser",)):
    """homes: paths that already exist; nss: names known to another NSS source. Nothing reads the host."""
    sudo_state = [sudo]
    admin = AccountAdmin(runner, audit, activity, account_reader, ProtectionPolicy(frozenset({"tester"})),
                         sudo_available=lambda: sudo_state[0], logged_in=lambda: logged_in,
                         nss_exists=lambda name: name in nss, path_exists=lambda path: path in homes)
    admin.sudo_state = sudo_state
    return admin


def script_admin_state(fake_runner, **states):
    """tester and alice are the sudo members in the fake accounts; both usable unless overridden."""
    states = {"tester": "P", "alice": "P", **states}
    fake_runner.script(PW_STATUS, stdout="".join(f"{n} {s} 01/01/2026 0 99999 7 -1\n" for n, s in states.items()))
    for name in states:
        fake_runner.script(["chage", "--list", "--", name], stdout=NEVER)


def account_calls(fake_runner):
    return [argv for argv, _ in fake_runner.calls if argv[0] not in ("passwd", "chage")]


# ---- plans: the command is derived from the checked fields

EXPECTED = {
    AccountPlan("create", "erin", login_shell="/bin/bash"):
        ("useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--", "erin"),
    AccountPlan("create", "erin", login_shell="/bin/bash", comment="Erin"):
        ("useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--comment", "Erin", "--", "erin"),
    AccountPlan("modify", "bob", comment="Bob B"): ("usermod", "--comment", "Bob B", "--", "bob"),
    AccountPlan("modify", "bob", login_shell="/bin/sh"): ("usermod", "--shell", "/bin/sh", "--", "bob"),
    AccountPlan("delete", "bob"): ("userdel", "--", "bob"),
    AccountPlan("delete", "bob", remove_home=True): ("userdel", "--remove", "--", "bob"),
    AccountPlan("lock", "bob"): ("usermod", "--lock", "--", "bob"),
    AccountPlan("unlock", "bob"): ("usermod", "--unlock", "--", "bob"),
    AccountPlan("disable", "bob"): ("usermod", "--expiredate", "1", "--", "bob"),
    AccountPlan("enable", "bob"): ("usermod", "--expiredate", "", "--", "bob"),
    AccountPlan("group_add", "bob", group="adm"): ("usermod", "--append", "--groups", "adm", "--", "bob"),
    AccountPlan("group_remove", "bob", group="docker"): ("gpasswd", "--delete", "bob", "docker"),
    AccountPlan("sudo_grant", "bob"): ("usermod", "--append", "--groups", "sudo", "--", "bob"),
    AccountPlan("sudo_revoke", "alice"): ("gpasswd", "--delete", "alice", "sudo"),
    AccountPlan("ssh_key_add", "bob", key_line=ED25519_KEY, fingerprint=ED25519_FP, expected_sha256="none"):
        helper_argv("add", "none"),
    AccountPlan("ssh_key_remove", "bob", fingerprint=ED25519_FP, expected_sha256="a" * 64):
        helper_argv("remove", ED25519_FP, "a" * 64),
}


def test_every_policy_action_has_an_audit_action_and_a_command():
    # password_set runs only interactively (INTERACTIVE_RULES), so it is tested separately.
    assert set(AUDIT_ACTIONS) == set(ACTIONS) == {plan.action for plan in EXPECTED} | {"password_set"}


def test_password_plan_command_is_interactive_only():
    from pyoctopus.core.command_rules import INTERACTIVE_RULES
    plan = AccountPlan("password_set", "bob")
    assert plan.argv == ("passwd", "--", "bob") and plan.audit_command == ["sudo", "-k", "--", "passwd", "--", "bob"]
    INTERACTIVE_RULES["passwd"](plan.argv[1:])
    with pytest.raises(CommandNotAllowed):
        ARGUMENT_RULES["passwd"](plan.argv[1:])               # never through a normal, captured run


@pytest.mark.parametrize("plan", list(EXPECTED), ids=lambda p: p.action)
def test_plan_command_is_derived_and_satisfies_the_rules(plan):
    assert plan.argv == EXPECTED[plan]
    ARGUMENT_RULES[plan.argv[0]](plan.argv[1:])
    assert plan.argv[-1] == plan.username or plan.argv[0] in ("gpasswd", "python3")
    assert plan.run_as == (plan.username if plan.argv[0] == "python3" else None)


@pytest.mark.parametrize("kwargs", [
    {"action": "lock", "username": "bob", "group": "adm"},          # group on a non-group action
    {"action": "group_add", "username": "bob"},                      # missing group
    {"action": "delete", "username": "bob", "comment": "x"},
    {"action": "lock", "username": "bob", "login_shell": "/bin/sh"},
    {"action": "modify", "username": "bob"},                         # nothing to change
    {"action": "modify", "username": "bob", "comment": "x", "login_shell": "/bin/sh"},
    {"action": "create", "username": "erin"},                        # no shell
    {"action": "lock", "username": "bob", "remove_home": True},      # only delete removes a home
    {"action": "format", "username": "bob"},
])
def test_inconsistent_plans_are_rejected(kwargs):
    with pytest.raises(ValueError):
        AccountPlan(**kwargs)


def test_plans_cannot_carry_a_separate_command():
    """Regression (Stage 4.2 review): argv used to be a free field, so the policy could check one
    account while the command changed another."""
    with pytest.raises(TypeError):
        AccountPlan("unlock", "bob", argv=("userdel", "--", "tester"))


# ---- execute: always re-checks against freshly read state

def test_success_is_audited_with_the_effective_command_and_linked_activity(fake_runner, audit, activity,
                                                                           account_reader):
    result = make_admin(fake_runner, audit, activity, account_reader).execute(AccountPlan("lock", "bob"))
    assert result.ok and result.outcome is Outcome.SUCCESS
    assert account_calls(fake_runner) == [("usermod", "--lock", "--", "bob")]
    [entry] = audit.recent()
    assert (entry["module"], entry["action"], entry["target"], entry["outcome"]) == \
        ("users", "user.lock", "bob", "success")
    assert entry["is_privileged"] == 1 and "sudo" in entry["command"]
    [row] = activity.for_user("bob")
    assert (row["operation"], row["group_name"], row["audit_id"]) == ("lock", None, result.audit_id)


def test_state_change_after_planning_is_caught(fake_runner, audit, activity, account_reader, account_files):
    plan = AccountPlan("lock", "bob")
    admin = make_admin(fake_runner, audit, activity, account_reader)
    assert admin.current_decision(plan).allowed
    text = account_files["passwd"].read_text().replace("bob:x:1002:1002", "bob:x:999:1002")   # now a system UID
    account_files["passwd"].write_text(text)
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and "system account" in result.message
    assert account_calls(fake_runner) == []
    assert audit.recent()[0]["outcome"] == "denied"


def test_protected_accounts_are_refused_at_execution(fake_runner, audit, activity, account_reader):
    admin = make_admin(fake_runner, audit, activity, account_reader)
    for plan in (AccountPlan("delete", "tester"), AccountPlan("modify", "root", comment="x"),
                 AccountPlan("group_add", "bob", group="shadow"), AccountPlan("group_add", "bob", group="sudo")):
        assert admin.execute(plan).outcome is Outcome.DENIED, plan
    assert account_calls(fake_runner) == []


def test_admin_changes_need_readable_admin_state(fake_runner, audit, activity, account_reader):
    no_sudo = make_admin(fake_runner, audit, activity, account_reader, sudo=False)
    result = no_sudo.execute(AccountPlan("lock", "alice"))
    assert result.outcome is Outcome.DENIED and "Cannot confirm" in result.message
    assert fake_runner.calls == []                                  # no sudo prompt or privileged read


def test_admin_change_allowed_when_another_viable_admin_remains(fake_runner, audit, activity, account_reader):
    script_admin_state(fake_runner)
    result = make_admin(fake_runner, audit, activity, account_reader).execute(AccountPlan("lock", "alice"))
    assert result.ok and account_calls(fake_runner) == [("usermod", "--lock", "--", "alice")]


def test_last_viable_admin_is_refused(fake_runner, audit, activity, account_reader):
    script_admin_state(fake_runner, tester="L")
    result = make_admin(fake_runner, audit, activity, account_reader).execute(AccountPlan("sudo_revoke", "alice"))
    assert result.outcome is Outcome.DENIED and "last known viable administrator" in result.message
    assert account_calls(fake_runner) == []


def test_unreadable_expiry_refuses_admin_changes(fake_runner, audit, activity, account_reader):
    script_admin_state(fake_runner)
    fake_runner.script(["chage", "--list", "--", "alice"], returncode=1, outcome=Outcome.DENIED,
                       stderr="sudo: a password is required")
    result = make_admin(fake_runner, audit, activity, account_reader).execute(AccountPlan("lock", "alice"))
    assert result.outcome is Outcome.DENIED and account_calls(fake_runner) == []


@pytest.mark.parametrize("logged_in,reason", [(frozenset({"bob"}), "active login sessions"),
                                               (None, "could not be determined")])
@pytest.mark.parametrize("action", ["delete", "disable"])
def test_logged_in_or_unknown_sessions_refuse_delete_and_disable(fake_runner, audit, activity, account_reader,
                                                                 logged_in, reason, action):
    admin = make_admin(fake_runner, audit, activity, account_reader, logged_in=logged_in)
    result = admin.execute(AccountPlan(action, "bob"))
    assert result.outcome is Outcome.DENIED and reason in result.message
    assert account_calls(fake_runner) == []


def test_group_operation_records_the_group(fake_runner, audit, activity, account_reader):
    make_admin(fake_runner, audit, activity, account_reader).execute(AccountPlan("group_add", "bob", group="adm"))
    entry = audit.recent()[0]
    assert entry["action"] == "user.group_add" and entry["target"] == "bob (adm)"
    assert activity.for_user("bob")[0]["group_name"] == "adm"


@pytest.mark.parametrize("outcome,returncode,stderr,expected", [
    (Outcome.DENIED, 1, "sudo: a password is required", "denied"),
    (Outcome.FAILURE, 6, "usermod: user 'bob' does not exist", "failure"),
    (Outcome.TIMEOUT, None, "", "timeout"),
    (Outcome.ERROR, None, "Command not found: usermod", "error"),
])
def test_command_failures_are_reported_and_audited(fake_runner, audit, activity, account_reader, outcome,
                                                   returncode, stderr, expected):
    fake_runner.script(["usermod", "--lock", "--", "bob"], returncode=returncode, stderr=stderr, outcome=outcome)
    result = make_admin(fake_runner, audit, activity, account_reader).execute(AccountPlan("lock", "bob"))
    assert not result.ok and result.outcome is outcome
    assert audit.recent()[0]["outcome"] == expected
    if stderr:
        assert stderr.splitlines()[0] in result.message


def test_values_outside_the_command_rules_never_run(audit, activity, account_reader):
    """The policy does not judge comment text; the runner's rule refuses it before anything starts."""
    from pyoctopus.core.runner import CommandRunner

    def must_not_run(*args, **kwargs):
        raise AssertionError("executed")
    runner = CommandRunner(euid=1000, which=lambda name, path=None: f"/usr/sbin/{name}", run_process=must_not_run)
    admin = make_admin(runner, audit, activity, account_reader)
    result = admin.execute(AccountPlan("modify", "bob", comment="Bob, Room 4"))
    assert result.outcome is Outcome.ERROR
    assert audit.recent()[0]["outcome"] == "error" and "Comment may not contain" in audit.recent()[0]["message"]


def test_cancelled_plan_is_audited_and_nothing_runs(fake_runner, audit, activity, account_reader):
    plan = AccountPlan("group_add", "bob", group="adm")
    audit_id = make_admin(fake_runner, audit, activity, account_reader).record_cancelled(plan)
    assert fake_runner.calls == []
    entry = audit.recent()[0]
    assert entry["id"] == audit_id and entry["outcome"] == "cancelled" and entry["action"] == "user.group_add"
    assert activity.for_user("bob")[0]["operation"] == "group_add"


def test_no_stdin_is_passed_to_account_commands(audit, activity, account_reader):
    """Nothing secret is ever sent; Stage 4 passes no passwords or keys to these commands."""
    seen = []

    class Recorder:
        is_root = False

        def run(self, argv, *, privileged=False, timeout=None, input_text=None, as_user=None):
            seen.append(input_text)
            return CommandResult(("sudo", "-n", "--", *argv), 0, "", "", 1, Outcome.SUCCESS, privileged)
    make_admin(Recorder(), audit, activity, account_reader).execute(AccountPlan("lock", "bob"))
    assert seen == [None]


# ---- Stage 4.3: user creation

def test_plan_create_builds_the_exact_command_without_running_anything(fake_runner, audit, activity,
                                                                         account_reader):
    outcome = make_admin(fake_runner, audit, activity, account_reader).plan_create("erin", "/bin/bash",
                                                                                   "  Erin Smith ")
    assert outcome.decision.allowed and outcome.plan is not None
    assert outcome.plan.argv == ("useradd", "--create-home", "--user-group", "--shell", "/bin/bash",
                                 "--comment", "Erin Smith", "--", "erin")
    assert any("No password is set" in w for w in outcome.plan.warnings)
    assert fake_runner.calls == [] and audit.recent() == []          # planning runs and records nothing


def test_empty_comment_adds_no_comment_option(fake_runner, audit, activity, account_reader):
    plan = make_admin(fake_runner, audit, activity, account_reader).plan_create(" erin ", "/bin/sh").plan
    assert plan.argv == ("useradd", "--create-home", "--user-group", "--shell", "/bin/sh", "--", "erin")


def test_plan_create_needs_sudo(fake_runner, audit, activity, account_reader):
    outcome = make_admin(fake_runner, audit, activity, account_reader, sudo=False).plan_create("erin", "/bin/bash")
    assert outcome.plan is None and "press 'a'" in outcome.decision.reasons[0]
    assert fake_runner.calls == []


@pytest.mark.parametrize("name,reason", [
    ("Alice", "Invalid username"), ("-o", "Invalid username"), ("a" * 33, "Invalid username"),
    ("al$ce", "Invalid username"), ("x$$", "Invalid username"), ("9lives", "Invalid username"),
    ("", "cannot be empty"), ("root", "reserved"), ("daemon", "reserved"), ("nobody", "reserved"),
    ("sshd", "reserved"), ("www-data", "reserved"), ("systemd-foo", "reserved"), ("_svc", "reserved"),
    ("sudo", "reserved"), ("bob", "already exists"), ("developers", "group named 'developers'"),
    ("ldapuser", "NSS source"),
])
def test_invalid_reserved_and_existing_names_are_refused(fake_runner, audit, activity, account_reader, name,
                                                         reason):
    outcome = make_admin(fake_runner, audit, activity, account_reader).plan_create(name, "/bin/bash")
    assert outcome.plan is None and any(reason in r for r in outcome.decision.reasons), outcome.decision.reasons


def test_machine_account_style_name_is_accepted(fake_runner, audit, activity, account_reader):
    plan = make_admin(fake_runner, audit, activity, account_reader).plan_create("pc01$", "/bin/sh").plan
    assert plan is not None and plan.argv[-1] == "pc01$"


@pytest.mark.parametrize("shell", ["/bin/zsh", "/usr/sbin/nologin", "bash", "/bin/bash;id", "", "/bin/bash "])
def test_shell_must_be_listed_in_etc_shells(fake_runner, audit, activity, account_reader, shell):
    outcome = make_admin(fake_runner, audit, activity, account_reader).plan_create("erin", shell)
    assert outcome.plan is None and "not a login shell listed in /etc/shells" in outcome.decision.reasons[0]


def test_unreadable_etc_shells_refuses_creation(fake_runner, audit, activity, account_reader, account_files):
    account_files["shells"].unlink()
    outcome = make_admin(fake_runner, audit, activity, account_reader).plan_create("erin", "/bin/bash")
    assert outcome.plan is None and "No login shells" in outcome.decision.reasons[0]


@pytest.mark.parametrize("comment", ["a:b", "Smith, Room 4", "x=1", "line\nbreak", "esc\x1b[31m", "x" * 65])
def test_bad_comments_are_refused(fake_runner, audit, activity, account_reader, comment):
    outcome = make_admin(fake_runner, audit, activity, account_reader).plan_create("erin", "/bin/bash", comment)
    assert outcome.plan is None and "Comment" in outcome.decision.reasons[0]


def test_existing_home_directory_is_refused(fake_runner, audit, activity, account_reader):
    admin = make_admin(fake_runner, audit, activity, account_reader, homes=("/home/erin",))
    outcome = admin.plan_create("erin", "/bin/bash")
    assert outcome.plan is None and "/home/erin already exists" in outcome.decision.reasons[0]


def test_home_base_comes_from_useradd_defaults(fake_runner, audit, activity, account_reader, account_files):
    account_files["useradd"].write_text("HOME=/srv/home\n")
    admin = make_admin(fake_runner, audit, activity, account_reader, homes=("/srv/home/erin",))
    assert "/srv/home/erin already exists" in admin.plan_create("erin", "/bin/bash").decision.reasons[0]


def created_admin(fake_runner, audit, activity, account_reader, tmp_path):
    root = tmp_path / "fake-root"
    return AccountAdmin(fake_runner, audit, activity, account_reader, ProtectionPolicy(frozenset({"tester"})),
                        sudo_available=lambda: True, logged_in=lambda: frozenset(), nss_exists=lambda n: False,
                        path_exists=lambda p: (root / p.lstrip("/")).exists())


def test_successful_creation_is_verified_and_audited(fake_runner, audit, activity, account_reader, tmp_path,
                                                     useradd_sim):
    admin = created_admin(fake_runner, audit, activity, account_reader, tmp_path)
    plan = admin.plan_create("erin", "/bin/bash", "Erin Smith").plan
    result = admin.execute(plan)
    assert result.ok and result.message == "user.create erin: done."
    assert result.details["verification"] == {"user_entry": True, "group_entry": True, "home": "/home/erin",
                                              "home_exists": True, "shell": "/bin/bash", "primary_group": "erin"}
    [entry] = audit.recent()
    assert (entry["action"], entry["outcome"], entry["target"]) == ("user.create", "success", "erin")
    assert entry["command"] == '["sudo", "-n", "--", "useradd", "--create-home", "--user-group", "--shell", ' \
                               '"/bin/bash", "--comment", "Erin Smith", "--", "erin"]'
    assert activity.for_user("erin")[0]["operation"] == "create"
    assert useradd_sim["calls"] == 1


def test_success_with_missing_home_is_reported(fake_runner, audit, activity, account_reader, tmp_path,
                                               useradd_sim):
    useradd_sim["mode"] = "no_home"
    admin = created_admin(fake_runner, audit, activity, account_reader, tmp_path)
    result = admin.execute(admin.plan_create("erin", "/bin/bash").plan)
    assert result.ok and "verification found: /home/erin was not created" in result.message
    assert "verification found" in audit.recent()[0]["message"]


@pytest.mark.parametrize("mode,outcome,found", [
    ("partial", Outcome.FAILURE, "found: user entry, home /home/erin"),
    ("timeout", Outcome.TIMEOUT, "found: user entry"),
])
def test_failed_creation_is_not_retried_and_partial_state_is_reported(fake_runner, audit, activity,
                                                                      account_reader, tmp_path, useradd_sim,
                                                                      mode, outcome, found):
    useradd_sim["mode"] = mode
    admin = created_admin(fake_runner, audit, activity, account_reader, tmp_path)
    result = admin.execute(admin.plan_create("erin", "/bin/bash").plan)
    assert not result.ok and result.outcome is outcome
    assert useradd_sim["calls"] == 1                                 # never retried
    assert "may be partly created" in result.message and found in result.message
    assert "Nothing was retried or removed" in result.message
    entry = audit.recent()[0]
    assert entry["outcome"] == outcome.value and "partly created" in entry["message"]


def test_clean_failure_says_nothing_was_created(fake_runner, audit, activity, account_reader, tmp_path,
                                                useradd_sim):
    useradd_sim["mode"] = "clean_fail"
    admin = created_admin(fake_runner, audit, activity, account_reader, tmp_path)
    result = admin.execute(admin.plan_create("erin", "/bin/bash").plan)
    assert result.outcome is Outcome.FAILURE and "already exists" in result.message
    assert "Nothing was created." in result.message and useradd_sim["calls"] == 1


def test_account_appearing_after_planning_is_caught_at_execution(fake_runner, audit, activity, account_reader,
                                                                 account_files, tmp_path, useradd_sim):
    admin = created_admin(fake_runner, audit, activity, account_reader, tmp_path)
    plan = admin.plan_create("erin", "/bin/bash").plan
    with account_files["passwd"].open("a") as f:                     # someone else created it meanwhile
        f.write("erin:x:1500:1500::/home/erin:/bin/bash\n")
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and "already exists" in result.message
    assert useradd_sim["calls"] == 0 and audit.recent()[0]["outcome"] == "denied"


def test_expired_sudo_at_execution_runs_nothing(fake_runner, audit, activity, account_reader, useradd_sim):
    admin = make_admin(fake_runner, audit, activity, account_reader)
    plan = admin.plan_create("erin", "/bin/bash").plan
    admin.sudo_state[0] = False
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and "sudo is not authenticated" in result.message
    assert useradd_sim["calls"] == 0 and audit.recent()[0]["outcome"] == "denied"


def test_cancelled_creation_is_audited(fake_runner, audit, activity, account_reader, useradd_sim):
    admin = make_admin(fake_runner, audit, activity, account_reader)
    admin.record_cancelled(admin.plan_create("erin", "/bin/bash").plan)
    entry = audit.recent()[0]
    assert (entry["action"], entry["outcome"]) == ("user.create", "cancelled") and useradd_sim["calls"] == 0
    assert activity.for_user("erin")[0]["operation"] == "create"


def test_nss_lookup_checks_users_and_groups(monkeypatch):
    import grp
    import pwd

    from pyoctopus.services.user_admin import nss_account_exists
    users, groups = {"ldapuser"}, {"ldapgroup"}

    def lookup(known):
        def get(name):
            if name not in known:
                raise KeyError(name)
            return object()
        return get
    monkeypatch.setattr(pwd, "getpwnam", lookup(users))
    monkeypatch.setattr(grp, "getgrnam", lookup(groups))
    assert nss_account_exists("ldapuser") and nss_account_exists("ldapgroup")
    assert not nss_account_exists("erin")


def test_logged_in_users_from_the_session_reader():
    from types import SimpleNamespace as NS

    from pyoctopus.services.user_admin import logged_in_users
    ok = NS(sessions=lambda: NS(error=None, sessions=(NS(user="alice"), NS(user=None), NS(user="alice"))))
    assert logged_in_users(ok) == frozenset({"alice"})
    assert logged_in_users(NS(sessions=lambda: NS(error="loginctl failed", sessions=()))) is None


@pytest.mark.parametrize("found,expected", [
    ({"user_entry": False, "primary_group": None, "shell": None, "home_exists": False, "home": "/home/erin"},
     "no user entry"),
    ({"user_entry": True, "primary_group": "users", "shell": "/bin/bash", "home_exists": True, "home": "/home/erin"},
     "primary group is 'users'"),
    ({"user_entry": True, "primary_group": "erin", "shell": "/bin/sh", "home_exists": True, "home": "/home/erin"},
     "shell is /bin/sh"),
])
def test_success_verification_mismatches_are_reported(found, expected):
    plan = AccountPlan("create", "erin", login_shell="/bin/bash")
    assert expected in AccountAdmin._creation_report(plan, found, ok=True)


# ---- Stage 4.4: lock / unlock / disable / enable and deletion


def sim_admin(fake_runner, audit, activity, account_reader, tmp_path, *, logged_in=frozenset(), sudo=True):
    root = tmp_path / "fake-root"
    sudo_state = [sudo]
    admin = AccountAdmin(fake_runner, audit, activity, account_reader, ProtectionPolicy(frozenset({"tester"})),
                         sudo_available=lambda: sudo_state[0], logged_in=lambda: logged_in,
                         nss_exists=lambda n: False, path_exists=lambda p: (root / p.lstrip("/")).exists())
    admin.sudo_state = sudo_state
    return admin


@pytest.mark.parametrize("action,state,problem", [
    ("lock", AccountState("L", None, False), "already locked"),
    ("unlock", AccountState("P", None, False), "not locked"),
    ("unlock", AccountState("NP", None, False), "not locked"),
    ("disable", AccountState("P", "x", True), "already disabled"),
    ("enable", AccountState("P", None, False), "no expiry date"),
    ("lock", AccountState(error="sudo refused"), "could not be read"),
])
def test_state_action_problems(action, state, problem):
    assert problem in state_action_problem(action, state)


@pytest.mark.parametrize("action,state", [
    ("lock", AccountState("P", None, False)), ("unlock", AccountState("L", None, False)),
    ("disable", AccountState("L", None, False)), ("enable", AccountState("P", "x", True)),
    ("enable", AccountState("P", "x", False)),                       # a future expiry date can be cleared
])
def test_state_actions_that_apply(action, state):
    assert state_action_problem(action, state) is None


@pytest.mark.parametrize("action,argv", [
    ("lock", ("usermod", "--lock", "--", "bob")),
    ("disable", ("usermod", "--expiredate", "1", "--", "bob")),
])
def test_state_change_plan_and_verified_execution(fake_runner, audit, activity, account_reader, tmp_path,
                                                  account_sim, action, argv):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    outcome = admin.plan_state_change("bob", action)
    assert outcome.plan.argv == argv and account_sim["calls"] == []
    result = admin.execute(outcome.plan)
    assert result.ok and result.message == f"user.{action} bob: done."
    assert account_sim["calls"] == [argv]
    entry = audit.recent(1)[0]
    assert (entry["action"], entry["outcome"]) == (f"user.{action}", "success")
    assert activity.for_user("bob")[0]["operation"] == action


def test_unlock_and_enable_reverse_lock_and_disable(fake_runner, audit, activity, account_reader, tmp_path,
                                                    account_sim):
    account_sim["password"]["bob"] = "L"
    account_sim["expires"]["bob"] = "Jan 02, 1970"
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    for action in ("unlock", "enable"):
        plan = admin.plan_state_change("bob", action).plan
        assert admin.execute(plan).ok
    assert account_sim["calls"] == [("usermod", "--unlock", "--", "bob"), ("usermod", "--expiredate", "", "--", "bob")]
    assert account_sim["password"]["bob"] == "P" and "bob" not in account_sim["expires"]
    enable = AccountPlan("enable", "bob")
    assert "--unlock" not in enable.argv                             # enabling never unlocks the password


def test_state_change_that_would_do_nothing_is_refused(fake_runner, audit, activity, account_reader, tmp_path,
                                                       account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    assert "not locked" in admin.plan_state_change("bob", "unlock").decision.reasons[0]
    assert "no expiry date" in admin.plan_state_change("bob", "enable").decision.reasons[0]
    assert account_sim["calls"] == []


@pytest.mark.parametrize("name,action,reason", [
    ("root", "lock", "root account is protected"), ("sshd", "disable", "system account"),
    ("tester", "lock", "running this PyOctopus session"), ("tester", "disable", "running this PyOctopus session"),
])
def test_state_change_protections(fake_runner, audit, activity, account_reader, tmp_path, account_sim, name,
                                  action, reason):
    outcome = sim_admin(fake_runner, audit, activity, account_reader, tmp_path).plan_state_change(name, action)
    assert outcome.plan is None and reason in outcome.decision.reasons[0]


def test_locking_the_last_viable_admin_is_refused(fake_runner, audit, activity, account_reader, tmp_path,
                                                  account_sim):
    account_sim["password"]["tester"] = "L"                          # alice is the only usable admin
    outcome = sim_admin(fake_runner, audit, activity, account_reader, tmp_path).plan_state_change("alice", "lock")
    assert "last known viable administrator" in outcome.decision.reasons[0]


def test_disabling_a_logged_in_user_is_refused(fake_runner, audit, activity, account_reader, tmp_path, account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path, logged_in=frozenset({"bob"}))
    assert "active login sessions" in admin.plan_state_change("bob", "disable").decision.reasons[0]
    assert admin.plan_state_change("bob", "lock").plan is not None   # locking is allowed (with a warning)


def test_state_change_needs_sudo_and_valid_input(fake_runner, audit, activity, account_reader, tmp_path, account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path, sudo=False)
    assert "needs sudo" in admin.plan_state_change("bob", "lock").decision.reasons[0]
    admin.sudo_state[0] = True
    assert "Invalid username" in admin.plan_state_change("Bob!", "lock").decision.reasons[0]
    with pytest.raises(ValueError):
        admin.plan_state_change("bob", "delete")


def test_failed_state_change_is_not_retried(fake_runner, audit, activity, account_reader, tmp_path, account_sim):
    account_sim["fail"]["usermod"] = (1, "usermod: cannot lock /etc/passwd; try again later.", Outcome.FAILURE)
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    result = admin.execute(admin.plan_state_change("bob", "lock").plan)
    assert result.outcome is Outcome.FAILURE and "state is unchanged. Nothing was retried" in result.message
    assert len(account_sim["calls"]) == 1


def test_state_change_verification_mismatch_is_reported():
    plan = AccountPlan("lock", "bob")
    found = {"password": "P", "expired": False, "expires": None, "error": None}
    assert "not locked as expected" in AccountAdmin._state_report(plan, found, ok=True)
    assert "appears locked now" in AccountAdmin._state_report(plan, dict(found, password="L"), ok=False)
    assert "could not be verified" in AccountAdmin._state_report(plan, dict(found, error="x"), ok=True)
    assert "not disabled" in AccountAdmin._state_report(AccountPlan("disable", "bob"), found, ok=True)


# deletion

def test_delete_keeps_the_home_by_default(fake_runner, audit, activity, account_reader, tmp_path, account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    outcome = admin.plan_delete("bob")
    plan = outcome.plan
    assert plan.argv == ("userdel", "--", "bob") and plan.typed_confirmation and not plan.remove_home
    assert any("are kept" in w and "UID 1002" in w for w in plan.warnings)
    result = admin.execute(plan)
    assert result.ok and result.message == "user.delete bob: done."
    assert (tmp_path / "fake-root" / "home" / "bob").is_dir()            # kept
    assert account_reader.snapshot().user("bob") is None
    entry = audit.recent(1)[0]
    assert (entry["action"], entry["outcome"]) == ("user.delete", "success")
    assert '"remove_home": false' in entry["details"]
    assert activity.for_user("bob")[0]["operation"] == "delete"


def test_delete_can_remove_the_home_as_an_opt_in(fake_runner, audit, activity, account_reader, tmp_path,
                                                 account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    plan = admin.plan_delete("bob", remove_home=True).plan
    assert plan.argv == ("userdel", "--remove", "--", "bob")
    assert any("permanently removed" in w for w in plan.warnings)
    result = admin.execute(plan)
    assert result.ok and not (tmp_path / "fake-root" / "home" / "bob").exists()
    assert '"remove_home": true' in audit.recent(1)[0]["details"]


def test_home_removal_is_refused_for_non_standard_or_shared_homes(fake_runner, audit, activity, account_reader,
                                                                  account_files, tmp_path, account_sim):
    text = account_files["passwd"].read_text()
    account_files["passwd"].write_text(text.replace("bob:x:1002:1002::/home/bob:", "bob:x:1002:1002::/srv:")
                                       + "carol:x:1003:1003::/home/carol:/bin/bash\n"
                                       + "dave:x:1004:1004::/home/carol/dave:/bin/bash\n")
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    assert "not at the standard location" in admin.home_removal_allowed("bob")
    assert "not at the standard location" in admin.plan_delete("bob", remove_home=True).decision.reasons[0]
    assert "also the home of dave" in admin.home_removal_allowed("carol")
    assert admin.plan_delete("bob").plan is not None                 # keeping the home is still possible
    # The re-check inside execute refuses it too, even for a hand-built plan.
    result = admin.execute(AccountPlan("delete", "carol", remove_home=True))
    assert result.outcome is Outcome.DENIED and account_sim["calls"] == []


@pytest.mark.parametrize("name,reason,logged_in", [
    ("root", "root account is protected", frozenset()),
    ("daemon", "system account", frozenset()),
    ("tester", "running this PyOctopus session", frozenset()),
    ("bob", "active login sessions", frozenset({"bob"})),
    ("bob", "could not be determined", None),
])
def test_deletion_protections(fake_runner, audit, activity, account_reader, tmp_path, account_sim, name, reason,
                              logged_in):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path, logged_in=logged_in)
    outcome = admin.plan_delete(name)
    assert outcome.plan is None and reason in outcome.decision.reasons[0]


def test_deleting_the_last_viable_admin_is_refused(fake_runner, audit, activity, account_reader, tmp_path,
                                                   account_sim):
    account_sim["password"]["tester"] = "L"
    outcome = sim_admin(fake_runner, audit, activity, account_reader, tmp_path).plan_delete("alice")
    assert "last known viable administrator" in outcome.decision.reasons[0]


def test_login_appearing_after_planning_is_caught_at_execution(fake_runner, audit, activity, account_reader,
                                                               tmp_path, account_sim):
    sessions = [frozenset()]
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    admin.logged_in = lambda: sessions[0]
    plan = admin.plan_delete("bob").plan
    sessions[0] = frozenset({"bob"})                                 # bob logs in while the dialog is open
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and account_sim["calls"] == []


def test_failed_deletion_is_not_retried_and_state_is_reported(fake_runner, audit, activity, account_reader,
                                                              tmp_path, account_sim):
    account_sim["fail"]["userdel"] = (8, "userdel: user bob is currently used by process 4242", Outcome.FAILURE)
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    result = admin.execute(admin.plan_delete("bob").plan)
    assert result.outcome is Outcome.FAILURE and "used by process 4242" in result.message
    assert "the account still exists; /home/bob still exists. Nothing was retried" in result.message
    assert len(account_sim["calls"]) == 1


def test_delete_verification_mismatches_are_reported():
    keep, remove = AccountPlan("delete", "bob"), AccountPlan("delete", "bob", remove_home=True)
    report = AccountAdmin._deletion_report
    assert "user entry is still present" in report(keep, {"user_entry": True, "home": "/home/bob",
                                                         "home_exists": True}, ok=True)
    assert "/home/bob still exists" in report(remove, {"user_entry": False, "home": "/home/bob",
                                                       "home_exists": True}, ok=True)
    assert "/home/bob no longer exists" in report(keep, {"user_entry": False, "home": "/home/bob",
                                                         "home_exists": False}, ok=True)
    assert "removed anyway" in report(keep, {"user_entry": False, "home": None, "home_exists": None}, ok=False)


def test_deletion_notes():
    assert "kept" in deletion_notes("/home/bob", 1002, False)[0]
    assert "cannot be undone" in deletion_notes("/home/bob", 1002, True)[0]


# ---- Stage 4.5: group membership and sudo


def test_audit_names_for_membership_actions():
    assert [AccountPlan(a, "bob", group="adm" if a.startswith("group") else None).audit_action
            for a in ("group_add", "group_remove", "sudo_grant", "sudo_revoke")] == \
        ["user.group_add", "user.group_remove", "user.sudo_grant", "user.sudo_revoke"]


def test_group_choices_exclude_blocked_admin_primary_and_current(account_reader):
    addable, removable = group_choices(account_reader.snapshot(), "bob")
    assert "developers" not in addable and "docker" not in addable          # already a member
    assert {"root", "shadow", "sudo", "bob"}.isdisjoint(addable)             # blocked / admin / primary
    assert "adm" in addable and "alice" in addable
    assert removable == ("developers", "docker")
    assert group_choices(account_reader.snapshot(), "ghost") == ((), ())


def test_group_add_uses_append_and_is_verified(fake_runner, audit, activity, account_reader, tmp_path, account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    outcome = admin.plan_group_change("bob", "group_add", "adm")
    plan = outcome.plan
    assert plan.argv == ("usermod", "--append", "--groups", "adm", "--", "bob")
    assert any("read all system logs" in w for w in plan.warnings)          # privileged group warning
    assert any("next login" in w for w in plan.warnings)
    result = admin.execute(plan)
    assert result.ok and result.message == "user.group_add bob (adm): done."
    snap = account_reader.snapshot()
    assert set(snap.supplementary_groups("bob")) == {"adm", "developers", "docker"}   # nothing replaced
    entry = audit.recent(1)[0]
    assert (entry["action"], entry["target"], entry["outcome"]) == ("user.group_add", "bob (adm)", "success")
    assert activity.for_user("bob")[0]["group_name"] == "adm"


def test_group_remove_is_verified(fake_runner, audit, activity, account_reader, tmp_path, account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    plan = admin.plan_group_change("bob", "group_remove", "docker").plan
    assert plan.argv == ("gpasswd", "--delete", "bob", "docker")
    assert admin.execute(plan).ok
    assert account_reader.snapshot().supplementary_groups("bob") == ("developers",)


@pytest.mark.parametrize("action,group,reason", [
    ("group_add", "shadow", "equivalent to root"), ("group_add", "root", "equivalent to root"),
    ("group_add", "sudo", "sudo access actions"), ("group_remove", "bob", "primary group"),
    ("group_add", "developers", "already a member"), ("group_remove", "adm", "not a supplementary member"),
    ("group_add", "nosuch", "not a local group"), ("group_add", "Bad Group", "Invalid group name"),
])
def test_group_change_refusals(fake_runner, audit, activity, account_reader, tmp_path, account_sim, action, group,
                               reason):
    outcome = sim_admin(fake_runner, audit, activity, account_reader, tmp_path).plan_group_change("bob", action, group)
    assert outcome.plan is None and reason in outcome.decision.reasons[0]
    assert account_sim["calls"] == []


def test_group_change_needs_sudo_and_a_group_action(fake_runner, audit, activity, account_reader, tmp_path,
                                                    account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path, sudo=False)
    assert "needs sudo" in admin.plan_group_change("bob", "group_add", "adm").decision.reasons[0]
    assert "needs sudo" in admin.plan_sudo_change("bob", "sudo_grant").decision.reasons[0]
    with pytest.raises(ValueError):
        admin.plan_group_change("bob", "sudo_grant", "sudo")
    with pytest.raises(ValueError):
        admin.plan_sudo_change("bob", "group_add")
    admin.sudo_state[0] = True
    assert "Invalid username" in admin.plan_sudo_change("Bob!", "sudo_grant").decision.reasons[0]
    assert "Invalid username" in admin.plan_group_change("Bob!", "group_add", "adm").decision.reasons[0]


def test_sudo_grant_and_revoke(fake_runner, audit, activity, account_reader, tmp_path, account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    grant = admin.plan_sudo_change("bob", "sudo_grant").plan
    assert grant.argv == ("usermod", "--append", "--groups", "sudo", "--", "bob")
    assert any("any command as root" in w for w in grant.warnings)
    assert any("does not verify the effective sudo privileges" in w for w in grant.warnings)
    assert admin.execute(grant).ok and "sudo" in account_reader.snapshot().supplementary_groups("bob")
    revoke = admin.plan_sudo_change("bob", "sudo_revoke").plan
    assert revoke.argv == ("gpasswd", "--delete", "bob", "sudo")
    assert any("may keep the sudo group until they log out" in w for w in revoke.warnings)
    assert admin.execute(revoke).ok and "sudo" not in account_reader.snapshot().supplementary_groups("bob")
    assert [e["action"] for e in audit.recent(2)] == ["user.sudo_revoke", "user.sudo_grant"]
    assert [r["group_name"] for r in activity.for_user("bob")] == ["sudo", "sudo"]
    assert '"group": "sudo"' in audit.recent(1)[0]["details"]


def test_sudo_grant_warns_when_the_user_cannot_authenticate(fake_runner, audit, activity, account_reader, tmp_path,
                                                            account_sim):
    account_sim["password"]["bob"] = "L"
    plan = sim_admin(fake_runner, audit, activity, account_reader, tmp_path).plan_sudo_change("bob", "sudo_grant").plan
    assert any("no usable password" in w for w in plan.warnings)


@pytest.mark.parametrize("name,action,reason", [
    ("root", "sudo_revoke", "root account is protected"),
    ("tester", "sudo_revoke", "running this PyOctopus session"),
    ("bob", "sudo_revoke", "not a member of 'sudo'"),
    ("alice", "sudo_grant", "already a member of 'sudo'"),
    ("sshd", "sudo_grant", "system account"),
])
def test_sudo_refusals(fake_runner, audit, activity, account_reader, tmp_path, account_sim, name, action, reason):
    outcome = sim_admin(fake_runner, audit, activity, account_reader, tmp_path).plan_sudo_change(name, action)
    assert outcome.plan is None and reason in outcome.decision.reasons[0]


def test_revoking_the_last_viable_admin_is_refused(fake_runner, audit, activity, account_reader, tmp_path,
                                                   account_sim):
    account_sim["password"]["tester"] = "L"
    outcome = sim_admin(fake_runner, audit, activity, account_reader, tmp_path).plan_sudo_change("alice", "sudo_revoke")
    assert "last known viable administrator" in outcome.decision.reasons[0]


def test_membership_change_after_planning_is_caught(fake_runner, audit, activity, account_reader, account_files,
                                                    tmp_path, account_sim):
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    plan = admin.plan_group_change("bob", "group_add", "adm").plan
    account_files["group"].write_text(account_files["group"].read_text().replace("adm:x:4:syslog,tester",
                                                                                 "adm:x:4:syslog,tester,bob"))
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and "already a member" in result.message
    assert account_sim["calls"] == []


def test_failed_membership_change_is_not_retried(fake_runner, audit, activity, account_reader, tmp_path, account_sim):
    account_sim["fail"]["gpasswd"] = (3, "gpasswd: cannot lock /etc/group; try again later.", Outcome.FAILURE)
    admin = sim_admin(fake_runner, audit, activity, account_reader, tmp_path)
    result = admin.execute(admin.plan_group_change("bob", "group_remove", "docker").plan)
    assert result.outcome is Outcome.FAILURE and "'docker' is unchanged. Nothing was retried" in result.message
    assert len(account_sim["calls"]) == 1


def test_membership_verification_mismatches_are_reported():
    add = AccountPlan("group_add", "bob", group="adm")
    report = AccountAdmin._membership_report
    assert "is not a member of 'adm'" in report(add, {"group": "adm", "member": False}, ok=True)
    assert "nevertheless changed" in report(add, {"group": "adm", "member": True}, ok=False)
    revoke = AccountPlan("sudo_revoke", "bob")
    assert "is still a member of 'sudo'" in report(revoke, {"group": "sudo", "member": True}, ok=True)
    assert report(revoke, {"group": "sudo", "member": False}, ok=True) is None


# ---- Stage 4.6: SSH public keys (the real helper, on fake homes under tmp_path)

def key_admin(fake_runner, audit, activity, account_reader, tmp_path, sudo=True):
    return sim_admin(fake_runner, audit, activity, account_reader, tmp_path, sudo=sudo)


def auth_keys(ssh_sim, user):
    return ssh_sim["home"](user) / ".ssh" / "authorized_keys"


def test_list_keys_needs_sudo_and_a_human_account(fake_runner, audit, activity, account_reader, tmp_path, ssh_sim):
    admin = key_admin(fake_runner, audit, activity, account_reader, tmp_path, sudo=False)
    assert "needs sudo" in admin.list_keys("bob").error and ssh_sim["helper_calls"] == []
    admin.sudo_state[0] = True
    for name in ("root", "sshd", "ghost"):
        assert "only for human accounts" in admin.list_keys(name).error
    assert "Invalid username" in admin.list_keys("Bob!").error
    listing = admin.list_keys("bob")
    assert listing.error is None and listing.keys == () and not listing.dir_exists
    assert ssh_sim["helper_calls"] == [("bob", "list", None)]           # ran as bob, not root


def test_add_key_end_to_end(fake_runner, audit, activity, account_reader, tmp_path, ssh_sim):
    admin = key_admin(fake_runner, audit, activity, account_reader, tmp_path)
    outcome = admin.plan_key_add("bob", "  " + ED25519_KEY + "\n")
    plan = outcome.plan
    assert plan.fingerprint == ED25519_FP and plan.expected_sha256 == "none" and plan.key_line == ED25519_KEY
    assert any("created with mode 0700" in w for w in plan.warnings)
    assert any("written with mode 0600" in w for w in plan.warnings)
    assert not auth_keys(ssh_sim, "bob").exists()                        # planning changes nothing
    result = admin.execute(plan)
    assert result.ok and result.message == "user.ssh_key_add bob: done.", result.message
    assert auth_keys(ssh_sim, "bob").read_text() == ED25519_KEY + "\n"
    assert ssh_sim["helper_calls"][-2] == ("bob", "add", ED25519_KEY + "\n")   # the key went on stdin
    entry = audit.recent(1)[0]
    assert (entry["action"], entry["outcome"]) == ("user.ssh_key_add", "success")
    details = json.loads(entry["details"])
    assert details["fingerprint"] == ED25519_FP and details["key_type"] == "ssh-ed25519"
    assert details["comment"] == "pyoctopus-test" and details["verification"]["file_mode"] == "0600"
    assert "authorized_keys helper" in entry["command"] and "AAAAC3Nza" not in entry["command"]
    assert "def run(op" not in entry["command"]                          # the helper source is not stored
    assert activity.for_user("bob")[0]["operation"] == "ssh_key_add"


def test_remove_key_end_to_end(fake_runner, audit, activity, account_reader, tmp_path, ssh_sim):
    path = auth_keys(ssh_sim, "bob")
    path.parent.mkdir(mode=0o700)
    path.write_text("# kept\n" + ED25519_KEY + "\n" + ECDSA_KEY + "\n")
    admin = key_admin(fake_runner, audit, activity, account_reader, tmp_path)
    plan = admin.plan_key_remove("bob", ECDSA_FP).plan
    assert any("Removes line 3" in w for w in plan.warnings)
    assert admin.execute(plan).ok
    assert path.read_text() == "# kept\n" + ED25519_KEY + "\n"
    assert audit.recent(1)[0]["action"] == "user.ssh_key_remove"


@pytest.mark.parametrize("text,reason", [
    ("-----BEGIN OPENSSH PRIVATE KEY-----", "PRIVATE"), (ED25519_KEY + "\n" + ECDSA_KEY, "one line"),
    ('command="x" ' + ED25519_KEY, "options"), ("nonsense", "unsupported"),
])
def test_bad_keys_are_refused_before_anything_runs(fake_runner, audit, activity, account_reader, tmp_path, ssh_sim,
                                                   text, reason):
    outcome = key_admin(fake_runner, audit, activity, account_reader, tmp_path).plan_key_add("bob", text)
    assert outcome.plan is None and reason in outcome.decision.reasons[0] and ssh_sim["helper_calls"] == []


def test_duplicate_key_is_refused(fake_runner, audit, activity, account_reader, tmp_path, ssh_sim):
    admin = key_admin(fake_runner, audit, activity, account_reader, tmp_path)
    admin.execute(admin.plan_key_add("bob", ED25519_KEY).plan)
    outcome = admin.plan_key_add("bob", ED25519_KEY.replace("pyoctopus-test", "other"))
    assert "already authorized" in outcome.decision.reasons[0]


def test_key_protections(fake_runner, audit, activity, account_reader, tmp_path, ssh_sim):
    admin = key_admin(fake_runner, audit, activity, account_reader, tmp_path)
    assert "only for human accounts" in admin.plan_key_add("root", ED25519_KEY).decision.reasons[0]
    assert "only for human accounts" in admin.plan_key_remove("sshd", ED25519_FP).decision.reasons[0]
    admin.execute(admin.plan_key_add("tester", ED25519_KEY).plan)       # adding to your own account is fine
    outcome = admin.plan_key_remove("tester", ED25519_FP)               # removing could cut off your access
    assert outcome.plan is None and "running this PyOctopus session" in outcome.decision.reasons[0]
    assert "not in" in admin.plan_key_remove("bob", ED25519_FP).decision.reasons[0]
    admin.sudo_state[0] = False
    assert "needs sudo" in admin.plan_key_add("bob", ED25519_KEY).decision.reasons[0]
    assert "needs sudo" in admin.plan_key_remove("bob", ED25519_FP).decision.reasons[0]
    admin.sudo_state[0] = True
    assert "Invalid username" in admin.plan_key_remove("Bob!", ED25519_FP).decision.reasons[0]


def test_unreadable_key_file_refuses_changes(fake_runner, audit, activity, account_reader, tmp_path, ssh_sim):
    home = ssh_sim["home"]("bob")
    (home / ".ssh").symlink_to(tmp_path)
    admin = key_admin(fake_runner, audit, activity, account_reader, tmp_path)
    for outcome in (admin.plan_key_add("bob", ED25519_KEY), admin.plan_key_remove("bob", ED25519_FP)):
        assert "could not be read" in outcome.decision.reasons[0] and "symlink" in outcome.decision.reasons[0]


def test_warnings_for_weak_rsa_options_and_non_default_key_file(fake_runner, audit, activity, account_reader,
                                                                tmp_path, ssh_sim):
    from tests.unit.test_ssh_keys import key, rsa_blob
    ssh_sim["sshd"] = "authorizedkeysfile /etc/ssh/authorized/%u\n"
    admin = key_admin(fake_runner, audit, activity, account_reader, tmp_path)
    plan = admin.plan_key_add("bob", key(rsa_blob(2048))).plan
    assert any("2048 bits" in w for w in plan.warnings) and any("not the default" in w for w in plan.warnings)
    path = auth_keys(ssh_sim, "bob")
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text('from="10.0.0.1" ' + ED25519_KEY + "\n")
    assert any("key options" in w for w in admin.plan_key_remove("bob", ED25519_FP).plan.warnings)


def test_file_changed_after_planning_is_refused_and_not_retried(fake_runner, audit, activity, account_reader,
                                                                tmp_path, ssh_sim):
    admin = key_admin(fake_runner, audit, activity, account_reader, tmp_path)
    plan = admin.plan_key_add("bob", ED25519_KEY).plan
    path = auth_keys(ssh_sim, "bob")
    path.parent.mkdir(mode=0o700)
    path.write_text(ECDSA_KEY + "\n")                                   # someone edited it meanwhile
    result = admin.execute(plan)
    assert result.outcome is Outcome.FAILURE and "changed since it was shown" in result.message
    assert "authorized_keys is unchanged. Nothing was retried" in result.message
    assert path.read_text() == ECDSA_KEY + "\n"
    assert [c[1] for c in ssh_sim["helper_calls"]].count("add") == 1


def test_cancelled_key_change_is_audited_with_the_fingerprint(fake_runner, audit, activity, account_reader,
                                                              tmp_path, ssh_sim):
    admin = key_admin(fake_runner, audit, activity, account_reader, tmp_path)
    admin.record_cancelled(admin.plan_key_add("bob", ED25519_KEY).plan)
    entry = audit.recent(1)[0]
    assert (entry["action"], entry["outcome"]) == ("user.ssh_key_add", "cancelled")
    assert json.loads(entry["details"])["fingerprint"] == ED25519_FP and "def run(op" not in entry["command"]


def test_key_verification_reports():
    add = AccountPlan("ssh_key_add", "bob", key_line=ED25519_KEY, fingerprint=ED25519_FP, expected_sha256="none")
    remove = AccountPlan("ssh_key_remove", "bob", fingerprint=ED25519_FP, expected_sha256="none")
    good = {"present": True, "file_mode": "0600", "dir_mode": "0700", "owner_ok": True, "error": None}
    report = AccountAdmin._key_report
    assert report(add, good, ok=True) is None
    assert "the key is still present" in report(remove, good, ok=True)
    bad = dict(good, present=False, file_mode="0644", dir_mode="0755", owner_ok=False)
    text = report(add, bad, ok=True)
    assert "missing" in text and "0644" in text and "0755" in text and "not owned" in text
    assert "nevertheless changed" in report(add, good, ok=False)
    assert "could not be verified" in report(add, {"error": "x"}, ok=True)


def test_key_plans_reject_inconsistent_fields():
    for kwargs in ({"action": "ssh_key_add", "username": "bob", "fingerprint": ED25519_FP, "expected_sha256": "none"},
                   {"action": "ssh_key_remove", "username": "bob", "fingerprint": ED25519_FP},
                   {"action": "lock", "username": "bob", "fingerprint": ED25519_FP},
                   {"action": "ssh_key_remove", "username": "bob", "key_line": ED25519_KEY,
                    "fingerprint": ED25519_FP, "expected_sha256": "none"}):
        with pytest.raises(ValueError):
            AccountPlan(**kwargs)
