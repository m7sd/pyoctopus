"""Service Management (Stage 5.1): systemctl rule, parsing, policy and audited execution.

All systemctl calls go to the systemd_sim fixture (tests/conftest.py); nothing reaches the real systemd.
"""

import json

import pytest

from pyoctopus.core.command_rules import SYSTEMCTL_PROPERTIES, systemctl
from pyoctopus.core.errors import CommandNotAllowed, ValidationError
from pyoctopus.core.results import Outcome
from pyoctopus.core.runner import CommandRunner
from pyoctopus.core.validators import validate_service_unit
from pyoctopus.services.service_admin import (
    ServiceAdmin,
    ServicePlan,
    merge,
    parse_list_unit_files,
    parse_list_units,
    parse_show,
)
from pyoctopus.services.service_policy import (
    NOT_TOGGLEABLE,
    PROTECTED_SERVICES,
    ServiceState,
    check,
    is_protected,
)

# ---- the systemctl argument rule

ALLOWED = [
    ["--version"],
    ["list-units", "--type=service", "--state=running,failed", "--no-legend", "--no-pager", "--plain"],
    ["list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"],
    ["list-unit-files", "--type=service", "--no-legend", "--no-pager"],
    ["is-active", "--", "firewalld.service"], ["is-enabled", "--", "cron.service"],
    ["status", "--no-pager", "--lines=20", "--", "ssh.service"],
    ["show", f"--property={SYSTEMCTL_PROPERTIES}", "--", "getty@tty1.service"],
    *[[action, "--", "nginx.service"] for action in ("start", "stop", "restart", "enable", "disable")],
    ["restart", "--", "systemd-fsck@dev-disk-by\\x2duuid-1.service"],
]
REFUSED = [
    ["mask", "--", "nginx.service"], ["unmask", "--", "nginx.service"], ["daemon-reload"], ["daemon-reexec"],
    ["reboot"], ["poweroff"], ["halt"], ["kexec"], ["isolate", "--", "rescue.target"], ["default"],
    ["start", "--", "multi-user.target"], ["stop", "--", "nginx.socket"], ["start", "nginx.service"],
    ["start", "--", "nginx"], ["start", "--", "*.service"], ["start", "--", "getty@.service"],
    ["start", "--", "../x.service"], ["start", "--", "-x.service"], ["start", "--", "a b.service"],
    ["start", "--", "nginx.service", "cron.service"], ["start", "--now", "--", "nginx.service"],
    ["enable", "--now", "--", "nginx.service"], ["stop", "--force", "--", "nginx.service"],
    ["kill", "--", "nginx.service"], ["edit", "--", "nginx.service"], ["set-property", "--", "nginx.service"],
    ["show", "--", "nginx.service"], ["show", "--property=ExecStart", "--", "nginx.service"],
    ["status", "--", "nginx.service"], ["status", "--no-pager", "--lines=99999", "--", "nginx.service"],
    ["list-units"], ["list-units", "--type=service", "--all"], ["--user", "start", "--", "nginx.service"],
    ["-H", "remote", "start", "--", "nginx.service"], ["is-active", "firewalld"],
]


@pytest.mark.parametrize("args", ALLOWED, ids=lambda a: " ".join(a)[:50])
def test_allowed_systemctl_shapes(args):
    systemctl(args)


@pytest.mark.parametrize("args", REFUSED, ids=lambda a: " ".join(a)[:50])
def test_refused_systemctl_shapes(args):
    with pytest.raises(CommandNotAllowed):
        systemctl(args)


def test_runner_enforces_the_systemctl_rule():
    runner = CommandRunner(euid=1000)
    assert runner.build_argv(["systemctl", "stop", "--", "nginx.service"], True) == \
        ["sudo", "-n", "--", "systemctl", "stop", "--", "nginx.service"]
    with pytest.raises(CommandNotAllowed):
        runner.build_argv(["systemctl", "mask", "--", "nginx.service"], True)


@pytest.mark.parametrize("unit", ["x" * 256 + ".service", "a..b.service", ".service", "@x.service", 5])
def test_unit_validation_edge_cases(unit):
    with pytest.raises(ValidationError):
        validate_service_unit(unit)


# ---- parsing

def test_parse_list_units_and_files_and_merge():
    units = parse_list_units("cron.service loaded active running Regular background processing\n"
                             "● apache2.service loaded failed failed The Apache HTTP Server\n"
                             "short.service loaded active\n"
                             "foo.socket loaded active listening Foo\n"
                             "bare.service loaded inactive dead\n")
    assert units == {"cron.service": ("loaded", "active", "running", "Regular background processing"),
                     "apache2.service": ("loaded", "failed", "failed", "The Apache HTTP Server"),
                     "bare.service": ("loaded", "inactive", "dead", "")}
    files = parse_list_unit_files("cron.service enabled enabled\nbackup.service disabled enabled\n"
                                  "getty@.service enabled enabled\nfoo.socket enabled\nbroken\n")
    assert files == {"cron.service": "enabled", "backup.service": "disabled", "getty@.service": "enabled"}
    rows = {r.unit: r for r in merge(units, files)}
    assert rows["cron.service"].boot == "enabled" and rows["apache2.service"].boot == ""
    assert (rows["backup.service"].load, rows["backup.service"].active) == ("not-loaded", "inactive")
    assert rows["getty@.service"].template and not rows["cron.service"].template
    assert [r.unit for r in merge(units, files)] == sorted(rows, key=str.lower)


def test_parse_show():
    state = parse_show("nginx.service", "Id=nginx.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                                        "UnitFileState=disabled\nDescription=A web server\nCanStart=yes\nCanStop=no\n"
                                        "FragmentPath=/lib/systemd/system/nginx.service\nMainPID=0\njunk\n")
    assert (state.load, state.active, state.sub, state.file_state) == ("loaded", "inactive", "dead", "disabled")
    assert state.can_start and not state.can_stop and state.main_pid == 0 and state.description == "A web server"
    assert parse_show("x.service", "MainPID=abc\n").main_pid == 0


# ---- policy (pure)

def st(unit="nginx.service", load="loaded", active="active", sub="running", file_state="enabled", **kw):
    return ServiceState(unit, load, active, sub, file_state, **kw)


@pytest.mark.parametrize("unit", sorted(PROTECTED_SERVICES) + ["user@1000.service", "user-runtime-dir@1000.service"])
def test_protected_services_cannot_be_stopped_or_disabled(unit):
    assert is_protected(unit)
    for action in ("stop", "disable"):
        decision = check(action, st(unit))
        assert not decision.allowed and "protected service" in decision.reasons[0]


def test_protected_service_restart_needs_a_high_severity_warning():
    decision = check("restart", st("ssh.service"))
    assert decision.allowed and decision.warnings[0].startswith("HIGH RISK") and "sshd -t" in decision.warnings[0]
    journald = check("restart", st("systemd-journald.service", file_state="static"))
    assert journald.allowed and "logging, logins, networking" in journald.warnings[0]
    assert not check("restart", st("cron.service")).warnings[0].startswith("HIGH RISK")


@pytest.mark.parametrize("action,state,reason", [
    ("start", st(active="active"), "already active"),
    ("start", st(active="activating"), "already activating"),
    ("start", st(active="inactive", can_start=False), "refuses manual starts"),
    ("stop", st(active="inactive"), "already inactive"),
    ("stop", st(active="failed"), "already failed"),
    ("stop", st(can_stop=False), "refuses manual stops"),
    ("restart", st(active="inactive"), "use start instead"),
    ("restart", st(can_start=False), "cannot be restarted"),
    ("enable", st(file_state="enabled"), "already enabled"),
    ("disable", st(file_state="disabled"), "already disabled"),
    ("enable", st(file_state="static"), "no [Install] section"),
    ("disable", st(file_state="indirect"), "Also="),
    ("enable", st(file_state="generated"), "generator"),
    ("enable", st(file_state=""), "cannot be enabled here"),
    ("disable", st(file_state="weird"), "cannot be disabled here"),
    ("start", st(load="not-found"), "not loaded"),
    ("start", st(load="masked", active="inactive"), "masked"),
    ("enable", st(file_state="masked"), "masked"),
])
def test_no_op_and_impossible_actions_are_refused(action, state, reason):
    decision = check(action, state)
    assert not decision.allowed and reason in decision.reasons[0], decision.reasons


@pytest.mark.parametrize("action,state,warning", [
    ("start", st(active="inactive"), None),
    ("start", st(active="failed"), None),
    ("stop", st(), "start again at the next boot"),
    ("stop", st(file_state="disabled"), "ends its processes"),
    ("restart", st(active="failed"), "briefly stops"),
    ("enable", st(file_state="disabled", active="inactive"), "use start for that"),
    ("enable", st(file_state="disabled"), "start automatically at boot"),
    ("disable", st(), "keeps running now"),
    ("disable", st(active="inactive"), "no longer start at boot"),
])
def test_allowed_actions_and_their_warnings(action, state, warning):
    decision = check(action, state)
    assert decision.allowed
    if warning:
        assert any(warning in w for w in decision.warnings)


def test_every_untoggleable_state_has_a_reason():
    for file_state in NOT_TOGGLEABLE:
        assert not check("enable", st(file_state=file_state)).allowed


def test_unknown_action_is_a_programming_error():
    with pytest.raises(ValueError):
        check("mask", st())
    with pytest.raises(ValueError):
        ServicePlan("mask", "nginx.service", st())
    with pytest.raises(ValidationError):
        ServicePlan("start", "nginx", st())


# ---- ServiceAdmin with the simulator

@pytest.fixture
def admin(fake_runner, audit, systemd_sim):
    sudo = [True]
    service = ServiceAdmin(fake_runner, audit, sudo_available=lambda: sudo[0])
    service.sudo = sudo
    return service


def changes(systemd_sim):
    return systemd_sim["changes"]


def test_list_services(admin, systemd_sim):
    listing = admin.list_services()
    assert listing.error is None
    rows = {r.unit: r for r in listing.services}
    assert rows["apache2.service"].active == "failed" and rows["cron.service"].boot == "enabled"
    assert rows["backup.service"].load == "not-loaded" and "getty@.service" in rows
    assert "masked.service" in rows and listing.get("nope.service") is None


def test_list_failures(admin, fake_runner, systemd_sim):
    real = fake_runner.run

    def broken(argv, **kwargs):
        if argv[1] == "list-unit-files":
            from pyoctopus.core.results import CommandResult
            return CommandResult(tuple(argv), 1, "", "Failed to list unit files: Access denied", 1, Outcome.FAILURE)
        if argv[1] == "list-units" and broken.units_fail:
            from pyoctopus.core.results import CommandResult
            return CommandResult(tuple(argv), 1, "", "System has not been booted with systemd as init system", 1,
                                 Outcome.FAILURE)
        return real(argv, **kwargs)
    broken.units_fail = False
    fake_runner.run = broken
    listing = admin.list_services()
    assert listing.services and "Boot states unavailable" in listing.notes[0]
    broken.units_fail = True
    assert "systemd is not running" in admin.list_services().error


def test_state_and_status(admin, fake_runner, systemd_sim):
    state = admin.state("cron.service")
    assert isinstance(state, ServiceState) and state.active == "active" and state.main_pid == 1234
    assert "Invalid service unit" in admin.state("../etc.service")
    assert admin.state("ghost.service").load == "not-found"
    assert "Active: active (running)" in admin.status_text("cron.service")
    assert "Active: inactive (dead)" in admin.status_text("nginx.service")     # exit 3, still shown
    assert "could not be found" in admin.status_text("ghost.service")
    assert "Invalid service unit" in admin.status_text("bad")
    assert [c for c in fake_runner.calls if c[1]] == []                  # reading never uses sudo


def test_state_read_failure(audit, fake_runner):
    admin = ServiceAdmin(fake_runner, audit, sudo_available=lambda: True)       # no simulator: scripted replies
    fake_runner.script(["systemctl", "show", f"--property={SYSTEMCTL_PROPERTIES}", "--", "x.service"], returncode=1,
                       stderr="Failed to connect to bus: No such file or directory", outcome=Outcome.FAILURE)
    assert "systemd is not running" in admin.state("x.service")
    fake_runner.script(["systemctl", "show", f"--property={SYSTEMCTL_PROPERTIES}", "--", "y.service"], stdout="junk\n")
    assert "Unexpected output" in admin.state("y.service")
    fake_runner.script(["systemctl", "show", f"--property={SYSTEMCTL_PROPERTIES}", "--", "z.service"], returncode=None,
                       outcome=Outcome.TIMEOUT)
    assert "timed out" in admin.state("z.service")


def test_options_list_every_decision(admin, systemd_sim):
    state, decisions = admin.options("cron.service")
    assert state.active == "active"
    assert {a: d.allowed for a, d in decisions.items()} == {"start": False, "stop": True, "restart": True,
                                                            "enable": False, "disable": True}
    assert admin.options("bad")[1] == {}


@pytest.mark.parametrize("action,unit,expected", [
    ("start", "nginx.service", {"active": "active"}), ("stop", "cron.service", {"active": "inactive"}),
    ("restart", "apache2.service", {"active": "active"}), ("enable", "nginx.service", {"boot": "enabled"}),
    ("disable", "cron.service", {"boot": "disabled"}),
])
def test_plan_and_execute_with_verification_and_audit(admin, audit, systemd_sim, action, unit, expected):
    outcome = admin.plan(action, unit)
    plan = outcome.plan
    assert plan.argv == ("systemctl", action, "--", unit) and changes(systemd_sim) == []
    result = admin.execute(plan)
    assert result.ok and result.message == f"service.{action} {unit}: done."
    assert changes(systemd_sim) == [(action, unit)]
    entry = audit.recent(1)[0]
    assert (entry["module"], entry["action"], entry["target"], entry["outcome"]) == \
        ("services", f"service.{action}", unit, "success")
    assert json.loads(entry["command"]) == ["sudo", "-n", "--", "systemctl", action, "--", unit]
    details = json.loads(entry["details"])
    for key, value in expected.items():
        assert details["after"][key] == value
    assert details["before"] != details["after"]


@pytest.mark.parametrize("action,unit,reason", [
    ("stop", "ssh.service", "protected service"), ("disable", "ssh.service", "protected service"),
    ("stop", "systemd-journald.service", "protected service"), ("stop", "getty@tty1.service", "protected service"),
    ("start", "cron.service", "already active"), ("enable", "systemd-journald.service", "no [Install] section"),
    ("start", "masked.service", "masked"), ("start", "ghost.service", "not loaded"),
    ("start", "locked.service", "refuses manual starts"), ("enable", "oneshot.service", "no [Install] section"),
])
def test_plan_refusals(admin, systemd_sim, action, unit, reason):
    outcome = admin.plan(action, unit)
    assert outcome.plan is None and reason in outcome.decision.reasons[0]
    assert changes(systemd_sim) == []


def test_plan_needs_sudo_and_a_readable_state(admin, systemd_sim):
    admin.sudo[0] = False
    assert "needs sudo" in admin.plan("start", "nginx.service").decision.reasons[0]
    admin.sudo[0] = True
    assert "could not be read" in admin.plan("start", "bad").decision.reasons[0]
    with pytest.raises(ValueError):
        admin.plan("mask", "nginx.service")


def test_state_change_after_planning_is_caught(admin, audit, systemd_sim):
    plan = admin.plan("start", "nginx.service").plan
    systemd_sim["units"]["nginx.service"].update(active="active", sub="running")     # started elsewhere
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and "already active" in result.message
    assert changes(systemd_sim) == [] and audit.recent(1)[0]["outcome"] == "denied"


def test_expired_sudo_runs_nothing(admin, audit, systemd_sim):
    plan = admin.plan("start", "nginx.service").plan
    admin.sudo[0] = False
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and changes(systemd_sim) == []


def test_unreadable_state_at_execution(admin, audit, systemd_sim):
    plan = admin.plan("start", "nginx.service").plan
    del systemd_sim["units"]["nginx.service"]
    result = admin.execute(plan)                                         # now not-found: refused
    assert result.outcome is Outcome.DENIED and "not loaded" in result.message


def test_failure_is_not_retried_and_state_is_reported(admin, audit, systemd_sim):
    systemd_sim["fail"]["start"] = (1, "Job for nginx.service failed because the control process exited.")
    result = admin.execute(admin.plan("start", "nginx.service").plan)
    assert result.outcome is Outcome.FAILURE and "control process exited" in result.message
    assert "unchanged (now inactive/dead" in result.message and "Nothing was retried" in result.message
    assert changes(systemd_sim) == [("start", "nginx.service")]
    assert audit.recent(1)[0]["outcome"] == "failure"


def test_success_without_the_expected_change_is_reported(admin, systemd_sim):
    systemd_sim["no_effect"] = {"enable"}
    result = admin.execute(admin.plan("enable", "nginx.service").plan)
    assert result.ok and "did not enable as expected" in result.message


def test_reports():
    plan = ServicePlan("start", "nginx.service", st(active="inactive"))
    report = ServiceAdmin(None, None, sudo_available=lambda: True)._report
    assert "nevertheless" in report(plan, st(active="active"), ok=False)
    assert "could not be verified" in report(plan, "boom", ok=True)
    assert report(plan, st(active="active"), ok=True) is None


def test_cancelled_is_audited_with_the_state(admin, audit, systemd_sim):
    admin.record_cancelled(admin.plan("stop", "cron.service").plan)
    entry = audit.recent(1)[0]
    assert (entry["action"], entry["outcome"]) == ("service.stop", "cancelled")
    assert json.loads(entry["details"])["before"]["active"] == "active" and changes(systemd_sim) == []


def test_argv_outside_the_rule_is_an_error(audit, monkeypatch):
    """Defence in depth: even a corrupted plan cannot reach systemctl with a refused shape."""
    def must_not_run(*args, **kwargs):
        raise AssertionError("executed")
    runner = CommandRunner(euid=1000, which=lambda name, path=None: f"/usr/bin/{name}", run_process=must_not_run)
    admin = ServiceAdmin(runner, audit, sudo_available=lambda: True)
    monkeypatch.setattr(admin, "state", lambda unit: st(unit, active="inactive"))
    monkeypatch.setattr(ServicePlan, "argv", property(lambda self: ("systemctl", "mask", "--", self.unit)))
    result = admin.execute(ServicePlan("start", "nginx.service", st(active="inactive")))
    assert result.outcome is Outcome.ERROR and audit.recent(1)[0]["outcome"] == "error"
