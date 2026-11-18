"""Firewall Management (Stage 6.1): validators, parsing, anti-lockout policy and audited execution.

ufw and 'sshd -T' go to the ufw_sim fixture (tests/conftest.py); nothing reaches the real firewall.
"""

import json

import pytest

from pyoctopus.core.errors import ValidationError
from pyoctopus.core.results import Outcome
from pyoctopus.core.validators import validate_firewall_action, validate_firewall_source, validate_rule_number
from pyoctopus.db.repositories import FirewallActionRepository
from pyoctopus.services.firewall_admin import FirewallAdmin, FirewallPlan, FirewallSnapshot, parse_rule_spec
from pyoctopus.services.firewall_policy import (
    Rule,
    RuleSpec,
    check_add,
    check_delete,
    check_disable,
    check_enable,
    parse_defaults,
    parse_show_added,
    parse_ssh_ports,
    parse_status,
)

NUMBERED = """Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 80,443/tcp                 ALLOW IN    Anywhere                   # web
[ 3] 3306/tcp                   ALLOW IN    10.0.0.0/8
[ 4] OpenSSH                    LIMIT IN    Anywhere
[ 5] Anywhere                   DENY IN     203.0.113.7
[ 6] 25/tcp                     DENY OUT    Anywhere
[ 7] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
[ 8] 2000:2100/udp              ALLOW IN    Anywhere
garbage line
[ 9] broken
"""


# ---- validators

def test_validators():
    assert validate_firewall_action(" LIMIT ") == "limit"
    assert validate_rule_number("12") == 12
    assert validate_firewall_source("10.0.0.5/8") == "10.0.0.0/8" and validate_firewall_source("2001:db8::1") == "2001:db8::1"
    for bad in ("reject", "", "allow;id"):
        with pytest.raises(ValidationError):
            validate_firewall_action(bad)
    for bad in ("0", "10000", "-1", "x", "1.5"):
        with pytest.raises(ValidationError):
            validate_rule_number(bad)
    for bad in ("0.0.0.0/0", "::/0", "999.1.1.1", "example.com", "10.0.0.0/33"):
        with pytest.raises(ValidationError):
            validate_firewall_source(bad)


def test_parse_rule_spec():
    assert parse_rule_spec("allow", "22", "tcp").argv == ("ufw", "allow", "22/tcp")
    spec = parse_rule_spec("deny", " 80 ", "TCP", "203.0.113.0/24")
    assert spec.argv == ("ufw", "deny", "from", "203.0.113.0/24", "to", "any", "port", "80", "proto", "tcp")
    assert spec.text == "deny 80/tcp from 203.0.113.0/24"
    assert parse_rule_spec("allow", "22", "tcp", "any").source is None
    with pytest.raises(ValidationError):
        parse_rule_spec("allow", "70000", "tcp")


# ---- parsing

def test_parse_status_numbered():
    state, rules = parse_status(NUMBERED)
    assert state == "active" and [r.number for r in rules] == [1, 2, 3, 4, 5, 6, 7, 8]
    web = rules[1]
    assert (web.to, web.action, web.direction, web.source, web.comment) == ("80,443/tcp", "ALLOW", "IN", "Anywhere", "web")
    assert rules[6].v6 and not rules[0].v6 and rules[5].direction == "OUT"
    assert parse_status("Status: inactive\n") == ("inactive", [])
    assert parse_status("nothing") == (None, [])


def test_ssh_detection():
    _, rules = parse_status(NUMBERED)
    ssh = [r.number for r in rules if r.allows_ssh((22,))]
    assert ssh == [1, 4, 7]                              # 22/tcp, OpenSSH (LIMIT), 22/tcp (v6); not DENY/OUT/UDP
    assert [r.number for r in rules if r.allows_ssh((2222,))] == [4]
    assert Rule(1, "20:25/tcp", "ALLOW", "IN", "Anywhere").allows_ssh((22,))
    assert Rule(1, "22", "ALLOW", "IN", "Anywhere").allows_ssh((22,))
    assert Rule(1, "Anywhere", "ALLOW", "IN", "10.0.0.1").allows_ssh((22,))
    assert Rule(1, "22/tcp on eth0", "ALLOW", "IN", "Anywhere").allows_ssh((22,))
    assert not Rule(1, "x:y/tcp", "ALLOW", "IN", "Anywhere").allows_ssh((22,))


def test_parse_show_added():
    rules = parse_show_added("Added user rules (see 'ufw status' for running firewall):\n"
                             "ufw allow 22/tcp\nufw allow OpenSSH\nufw deny out 25\n"
                             "ufw allow from 10.0.0.0/8 to any port 3306 proto tcp\nufw limit from any to any app OpenSSH\n"
                             "ufw allow from 192.0.2.1\nufw allow\nnot ufw\n")
    assert [(r.to, r.action, r.direction, r.source) for r in rules] == [
        ("22/tcp", "ALLOW", "IN", "Anywhere"), ("OpenSSH", "ALLOW", "IN", "Anywhere"), ("25", "DENY", "OUT", "Anywhere"),
        ("3306/tcp", "ALLOW", "IN", "10.0.0.0/8"), ("OpenSSH", "LIMIT", "IN", "Anywhere"),
        ("Anywhere", "ALLOW", "IN", "192.0.2.1")]
    assert parse_show_added("Added user rules:\n(None)\n") == []


def test_parse_defaults_and_ssh_ports():
    assert parse_defaults('# x\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n'
                          "DEFAULT_FORWARD_POLICY='REJECT'\nIPV6=yes\nDEFAULT_X=1\n") == \
        {"incoming": "deny", "outgoing": "allow", "routed": "reject"}
    assert parse_defaults('DEFAULT_INPUT_POLICY="WEIRD"\n')["incoming"] == "unknown"
    assert parse_ssh_ports("port 2222\nport 22\naddressfamily any\nport x\n") == (22, 2222)


# ---- policy (pure)

SSH4 = Rule(1, "22/tcp", "ALLOW", "IN", "Anywhere")
SSH6 = Rule(2, "22/tcp (v6)", "ALLOW", "IN", "Anywhere (v6)")
WEB = Rule(3, "80/tcp", "ALLOW", "IN", "Anywhere")
DENY_IN = {"incoming": "deny", "outgoing": "allow"}


def test_enable_without_an_ssh_rule_is_high_risk():
    decision = check_enable(False, [WEB], DENY_IN, (22,))
    assert decision.allowed and decision.warnings[0].startswith("HIGH RISK") and "allow 22/tcp" in decision.warnings[0]
    assert not check_enable(False, [SSH4, WEB], DENY_IN, (22,)).warnings[0].startswith("HIGH RISK")
    assert not check_enable(False, [WEB], {"incoming": "allow"}, (22,)).warnings[0].startswith("HIGH RISK")
    assert not check_enable(False, [WEB], DENY_IN, ()).warnings[0].startswith("HIGH RISK")       # no sshd
    unknown = check_enable(False, [WEB], DENY_IN, None)                                         # port unknown
    assert unknown.warnings[0].startswith("HIGH RISK") and any("22 is assumed" in w for w in unknown.warnings)
    assert "already active" in check_enable(True, [], DENY_IN, (22,)).reasons[0]


def test_disable():
    assert "already inactive" in check_disable(False).reasons[0]
    assert "stops filtering" in check_disable(True).warnings[0]


def test_add_duplicates_and_warnings():
    assert "already exists" in check_add(RuleSpec("allow", 80, "tcp"), [WEB], (22,)).reasons[0]
    assert check_add(RuleSpec("allow", 80, "tcp", "10.0.0.0/8"), [WEB], (22,)).allowed
    assert "HIGH RISK" in check_add(RuleSpec("deny", 22, "tcp", "203.0.113.0/24"), [], (22,)).warnings[0]
    assert any("6 connections" in w for w in check_add(RuleSpec("limit", 22, "tcp"), [], (22,)).warnings)


def test_delete_anti_lockout_per_address_family():
    rules = [SSH4, SSH6, WEB]
    assert "last rule allowing SSH over IPv4" in check_delete(SSH4, 1, True, rules, (22,)).reasons[0]
    assert "last rule allowing SSH over IPv6" in check_delete(SSH6, 2, True, rules, (22,)).reasons[0]
    other = Rule(4, "OpenSSH", "ALLOW", "IN", "Anywhere")
    decision = check_delete(SSH4, 1, True, rules + [other], (22,))
    assert decision.allowed and "other rules still allow it" in decision.warnings[0]
    assert check_delete(WEB, 3, True, rules, (22,)).allowed
    assert "no rule number 9" in check_delete(None, 9, True, rules, (22,)).reasons[0]
    assert "enable it first" in check_delete(SSH4, 1, False, rules, (22,)).reasons[0]


# ---- FirewallAdmin with the simulator

@pytest.fixture
def admin(fake_runner, audit, db, ufw_sim, tmp_path):
    defaults = tmp_path / "default-ufw"
    defaults.write_text('DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n')
    sudo = [True]
    changed = []
    fw = FirewallAdmin(fake_runner, audit, FirewallActionRepository(db), sudo_available=lambda: sudo[0],
                       defaults_path=defaults, on_change=lambda: changed.append(1))
    fw.sudo, fw.changed = sudo, changed
    return fw


def test_snapshot_active_and_inactive(admin, ufw_sim):
    snap = admin.snapshot()
    assert snap.active is True and snap.ssh_ports == (22,) and snap.defaults["incoming"] == "deny"
    assert [r.text for r in snap.rules][:2] == ["22/tcp ALLOW IN Anywhere", "80/tcp ALLOW IN Anywhere"]
    assert snap.rule(4).v6 and snap.rule(99) is None
    ufw_sim["active"] = False
    snap = admin.snapshot()
    assert snap.active is False and [r.number for r in snap.rules] == [None, None, None]     # from 'show added'


def test_snapshot_without_sudo_reads_only_the_defaults(admin, fake_runner, ufw_sim):
    admin.sudo[0] = False
    snap = admin.snapshot()
    assert snap.active is None and "need sudo" in snap.error and snap.defaults["incoming"] == "deny"
    assert fake_runner.calls == []


def test_snapshot_failures(fake_runner, audit, db, tmp_path):            # scripted replies, no simulator
    fw = FirewallAdmin(fake_runner, audit, FirewallActionRepository(db), sudo_available=lambda: True,
                       defaults_path=tmp_path / "missing")
    fake_runner.script(["ufw", "status", "numbered"], returncode=1, outcome=Outcome.DENIED,
                       stderr="sudo: a password is required")
    snap = fw.snapshot()
    assert "sudo refused" in snap.error and "cannot read" in snap.notes[0]
    fake_runner.script(["ufw", "status", "numbered"], stdout="huh\n")
    assert "Unexpected output" in fw.snapshot().error
    fake_runner.script(["ufw", "status", "numbered"], returncode=None, outcome=Outcome.ERROR,
                       stderr="Command not found: ufw")
    assert "not installed" in fw.snapshot().error
    fake_runner.script(["ufw", "status", "numbered"], returncode=None, outcome=Outcome.TIMEOUT)
    assert "timed out" in fw.snapshot().error
    fake_runner.script(["ufw", "status", "numbered"], returncode=2, outcome=Outcome.FAILURE, stderr="ERROR: problem")
    assert "failed: ERROR: problem" in fw.snapshot().error
    fake_runner.script(["ufw", "status", "numbered"], stdout="Status: inactive\n")
    fake_runner.script(["ufw", "show", "added"], returncode=1, outcome=Outcome.FAILURE, stderr="boom")
    snap = fw.snapshot()
    assert snap.active is False and any("could not be listed" in n for n in snap.notes)
    assert any("22 is assumed" in n for n in snap.notes)                 # sshd -T gave no port


def test_sshd_not_installed(admin, ufw_sim):
    ufw_sim["sshd"] = None
    snap = admin.snapshot()
    assert snap.ssh_ports == () and any("not installed" in n for n in snap.notes)


def plan_of(outcome):
    assert outcome.plan is not None, outcome.decision.reasons
    return outcome.plan


def test_add_rule_end_to_end(admin, audit, db, ufw_sim):
    plan = plan_of(admin.plan_add("allow", "443", "tcp"))
    assert plan.argv == ("ufw", "allow", "443/tcp") and ufw_sim["changes"] == []
    result = admin.execute(plan)
    assert result.ok and result.message == "firewall.rule_add allow 443/tcp: done."
    assert ufw_sim["changes"] == [("allow", "443/tcp")] and admin.changed
    entry = audit.recent(1)[0]
    assert (entry["module"], entry["action"], entry["outcome"]) == ("firewall", "firewall.rule_add", "success")
    assert json.loads(entry["command"]) == ["sudo", "-n", "--", "ufw", "allow", "443/tcp"]
    details = json.loads(entry["details"])
    assert "443/tcp ALLOW IN Anywhere" in details["after"]["rules"] and "443/tcp ALLOW IN Anywhere" not in details["before"]["rules"]
    [row] = FirewallActionRepository(db).for_audit(entry["id"])
    assert (row["operation"], row["port"], row["protocol"], row["direction"]) == ("allow", 443, "tcp", "in")


def test_add_rule_with_a_source(admin, ufw_sim):
    plan = plan_of(admin.plan_add("deny", "80", "tcp", "203.0.113.0/24"))
    assert admin.execute(plan).ok
    assert ufw_sim["changes"] == [("deny", "from", "203.0.113.0/24", "to", "any", "port", "80", "proto", "tcp")]


def test_add_refusals(admin, ufw_sim):
    assert "already exists" in admin.plan_add("allow", "80", "tcp").decision.reasons[0]
    assert "already exists" in admin.plan_add("allow", "3306", "tcp", "10.0.0.0/8").decision.reasons[0]
    assert "Invalid port" in admin.plan_add("allow", "0", "tcp").decision.reasons[0]
    assert "Invalid protocol" in admin.plan_add("allow", "22", "icmp").decision.reasons[0]
    assert "anywhere" in admin.plan_add("allow", "22", "tcp", "0.0.0.0/0").decision.reasons[0]
    admin.sudo[0] = False
    assert "needs sudo" in admin.plan_add("allow", "8080", "tcp").decision.reasons[0]
    assert ufw_sim["changes"] == []


def test_delete_end_to_end_and_anti_lockout(admin, audit, db, ufw_sim):
    assert "last rule allowing SSH over IPv4" in admin.plan_delete(1).decision.reasons[0]
    plan = plan_of(admin.plan_delete(2))                               # 80/tcp (v4)
    assert plan.argv == ("ufw", "--force", "delete", "2") and plan.rule_text == "80/tcp ALLOW IN Anywhere"
    result = admin.execute(plan)
    assert result.ok and "rule 2: 80/tcp ALLOW IN Anywhere" in result.message
    row = FirewallActionRepository(db).for_audit(audit.recent(1)[0]["id"])[0]
    assert (row["operation"], row["rule_text"]) == ("delete", "80/tcp ALLOW IN Anywhere")
    assert "no rule number 42" in admin.plan_delete(42).decision.reasons[0]
    assert "Invalid rule number" in admin.plan_delete("x").decision.reasons[0]


def test_renumbered_rule_is_refused_at_execution(admin, ufw_sim):
    plan = plan_of(admin.plan_delete(2))                               # 80/tcp
    ufw_sim["rules"].pop(1)                                            # someone deleted 80/tcp: rule 2 is now 3306
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and "has changed since it was shown" in result.message
    assert ufw_sim["changes"] == []


def test_toggle_enable_and_disable(admin, ufw_sim):
    disable = plan_of(admin.plan_toggle())
    assert disable.action == "disable" and disable.argv == ("ufw", "disable")
    assert admin.execute(disable).ok and ufw_sim["active"] is False
    enable = plan_of(admin.plan_toggle())
    assert enable.argv == ("ufw", "--force", "enable") and not enable.warnings[0].startswith("HIGH RISK")
    assert admin.execute(enable).ok and ufw_sim["active"] is True


def test_enable_without_ssh_rule_warns_from_the_saved_rules(admin, ufw_sim):
    ufw_sim["active"] = False
    ufw_sim["rules"] = [r for r in ufw_sim["rules"] if r["to"] != "22/tcp"]
    plan = plan_of(admin.plan_toggle())
    assert plan.action == "enable" and plan.warnings[0].startswith("HIGH RISK")


def test_state_change_after_planning_is_caught(admin, audit, ufw_sim):
    plan = plan_of(admin.plan_toggle())                                # disable
    ufw_sim["active"] = False
    result = admin.execute(plan)
    assert result.outcome is Outcome.DENIED and "already inactive" in result.message


def test_expired_sudo_and_unreadable_state(admin, ufw_sim):
    plan = plan_of(admin.plan_add("allow", "8080", "tcp"))
    admin.sudo[0] = False
    assert admin.execute(plan).outcome is Outcome.DENIED and ufw_sim["changes"] == []
    assert "needs sudo" in admin.plan_toggle().decision.reasons[0]
    assert "needs sudo" in admin.plan_delete(2).decision.reasons[0]
    assert "could not be read" in admin.decision(plan, FirewallSnapshot(error="x")).reasons[0]


def test_failure_is_not_retried(admin, audit, ufw_sim):
    ufw_sim["fail"]["add"] = (1, "ERROR: Could not update running firewall")
    result = admin.execute(plan_of(admin.plan_add("allow", "8080", "tcp")))
    assert result.outcome is Outcome.FAILURE and "Could not update running firewall" in result.message
    assert "unchanged. Nothing was retried" in result.message and len(ufw_sim["changes"]) == 1


def test_success_without_effect_is_reported(admin, ufw_sim):
    ufw_sim["no_effect"] = {"enable"}
    ufw_sim["active"] = False
    result = admin.execute(plan_of(admin.plan_toggle()))
    assert result.ok and "did not take effect" in result.message


def test_reports_and_reached():
    plan = FirewallPlan("enable")
    report = FirewallAdmin(None, None, None, sudo_available=lambda: True)._report
    assert "nevertheless changed" in report(plan, FirewallSnapshot(active=False), FirewallSnapshot(active=True), False)
    assert "could not be verified" in report(plan, FirewallSnapshot(), FirewallSnapshot(error="x"), True)


def test_cancelled_is_audited(admin, audit, db, ufw_sim):
    admin.record_cancelled(plan_of(admin.plan_add("limit", "22", "tcp", "10.0.0.0/8")))
    entry = audit.recent(1)[0]
    assert (entry["action"], entry["outcome"]) == ("firewall.rule_add", "cancelled") and ufw_sim["changes"] == []
    assert FirewallActionRepository(db).for_audit(entry["id"])[0]["source"] == "10.0.0.0/8"


def test_plans_reject_inconsistent_fields():
    for kwargs in ({"action": "drop"}, {"action": "rule_add"}, {"action": "rule_delete"},
                   {"action": "enable", "number": 1}, {"action": "enable", "spec": RuleSpec("allow", 1, "tcp")}):
        with pytest.raises(ValueError):
            FirewallPlan(**kwargs)
    assert FirewallPlan("enable").target == "ufw"


def test_corrupted_plan_never_reaches_ufw(admin, audit, ufw_sim, monkeypatch):
    plan = plan_of(admin.plan_add("allow", "8080", "tcp"))
    monkeypatch.setattr(FirewallPlan, "argv", property(lambda self: ("ufw", "reset")))
    result = admin.execute(plan)
    assert result.outcome is Outcome.ERROR and ufw_sim["changes"] == []
