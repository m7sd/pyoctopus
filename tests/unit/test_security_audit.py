"""Security posture scan and SSH login monitoring (Stage 7.1). Everything reads a fake host tree
(tests/conftest.py make_security_root) and a FakeRunner: nothing on this machine is read or run."""

import datetime as dt
import os
from pathlib import Path

import pytest

from pyoctopus.config import Thresholds
from pyoctopus.core.command_rules import JOURNALCTL_AUTH, JOURNALCTL_SSH
from pyoctopus.core.results import Outcome
from pyoctopus.db.repositories import SecurityEventRepository
from pyoctopus.services.accounts import AccountReader
from pyoctopus.services.firewall_status import UfwStatusReader
from pyoctopus.services.security_audit import (
    SSHD_EFFECTIVE,
    Finding,
    ScanResult,
    SecurityScanner,
    brute_force_sources,
    matches,
    parse_listeners,
    parse_log_time,
    parse_ssh_log,
    parse_sshd_effective,
)
from tests.conftest import FAKE_PASSWD, SECURITY_NOW, make_security_root

JOURNAL = ["journalctl", *JOURNALCTL_SSH]
AUTH_JOURNAL = ["journalctl", *JOURNALCTL_AUTH]


@pytest.fixture
def host(tmp_path):
    return make_security_root(tmp_path / "host")


def make_scanner(fake_runner, audit, db, account_files, ufw_conf, root, *, sudo=False, passwd=None, **kwargs):
    if passwd is not None:
        account_files["passwd"].write_text(passwd)
    accounts = AccountReader(fake_runner, passwd_path=account_files["passwd"], group_path=account_files["group"],
                             login_defs_path=account_files["login.defs"], shells_path=account_files["shells"],
                             useradd_defaults_path=account_files["useradd"])
    return SecurityScanner(fake_runner, audit, SecurityEventRepository(db), accounts,
                           UfwStatusReader(fake_runner, conf_path=ufw_conf), sudo_available=lambda: sudo,
                           root=root, owner_uid=os.getuid(), now=lambda: SECURITY_NOW, **kwargs)


@pytest.fixture
def scan(fake_runner, audit, db, account_files, ufw_conf, host):
    """scan(**overrides) -> {finding id: Finding} on a fresh fake tree with the given file overrides."""
    def run(*, sudo=False, passwd=None, result=False, **files):
        make_security_root(host, **files)
        for relative, text in files.items():
            if text is None:
                (host / relative).unlink(missing_ok=True)
        scanner = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host, sudo=sudo, passwd=passwd)
        outcome = scanner.scan()
        return outcome if result else {f.id: f for f in outcome.findings}
    return run


def by_id(result: ScanResult) -> dict[str, Finding]:
    return {f.id: f for f in result.findings}


# ---------------------------------------------------------------- pure parsers

def test_parse_sshd_effective_keeps_the_first_value():
    values = parse_sshd_effective("port 22\npermitrootlogin No\nport 2222\n\nmaxauthtries 3\n")
    assert values == {"port": "22", "permitrootlogin": "no", "maxauthtries": "3"}


def test_parse_listeners():
    from tests.conftest import FAKE_PROC_TCP, FAKE_PROC_TCP6, FAKE_PROC_UDP
    assert parse_listeners(FAKE_PROC_TCP, "tcp") == [("tcp", 22, True), ("tcp", 631, False), ("tcp", 3306, True)]
    assert parse_listeners(FAKE_PROC_TCP6, "tcp6") == [("tcp", 80, True)]
    assert parse_listeners(FAKE_PROC_UDP, "udp") == [("udp", 68, True)]
    connected_udp = "header\n 0: 00000000:0035 0100007F:0035 01 0 0\n"
    malformed = "header\n 0: nonsense\n 1: 00000000:ZZZZ 00000000:0000 0A\n 2: 0000\n"
    assert parse_listeners(connected_udp, "udp") == [] and parse_listeners(malformed, "tcp") == []


@pytest.mark.parametrize("line, expected", [
    ("2026-11-18T11:00:00.123456+00:00 host sshd[1]: x", dt.datetime(2026, 11, 18, 11, 0, 0, 123456, dt.timezone.utc)),
    ("2026-11-18T11:00:00 host sshd[1]: x", dt.datetime(2026, 11, 18, 11, 0, tzinfo=dt.timezone.utc)),
    ("Nov 18 11:00:00 host sshd[1]: x", dt.datetime(2026, 11, 18, 11, 0, tzinfo=dt.timezone.utc)),
    ("Nov  8 09:05:01 host sshd[1]: x", dt.datetime(2026, 11, 8, 9, 5, 1, tzinfo=dt.timezone.utc)),
    ("Dec 31 23:00:00 host sshd[1]: x", dt.datetime(2025, 12, 31, 23, 0, tzinfo=dt.timezone.utc)),  # last year
    ("2026-13-45T99:00:00 host sshd[1]: x", None),
    ("Feb 30 10:00:00 host sshd[1]: x", None),
    ("Foo 30 10:00:00 host sshd[1]: x", None),
    ("garbage", None),
    ("", None),
])
def test_parse_log_time(line, expected):
    assert parse_log_time(line, SECURITY_NOW) == expected


def iso(minutes_ago):
    return (SECURITY_NOW - dt.timedelta(minutes=minutes_ago)).isoformat()


def test_parse_ssh_log_counts_each_attempt_once():
    lines = [
        f"{iso(50)} h sshd[1]: Invalid user admin from 203.0.113.9 port 4000",
        f"{iso(50)} h sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2",
        f"{iso(50)} h sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2",
        f"{iso(40)} h sshd[2]: Invalid user test from 203.0.113.9 port 4001",       # key-only server: no Failed
        f"{iso(30)} h sshd[3]: Failed publickey for root from 2001:db8::1 port 4002 ssh2",
        f"{iso(30)} h sshd[3]: Failed none for  from 198.51.100.1 port 4003 ssh2",
        f"{iso(20)} h sshd[4]: Accepted password for alice from 192.0.2.1 port 4004 ssh2",
        f"{iso(20)} h sshd[4]: Failed password for root from not-an-ip port 4005 ssh2",
        f"{iso(20)} h sshd[4]: Invalid user x from not-an-ip port 4006",
        f"{iso(20)} h sshd[4]: Accepted password for x from not-an-ip port 4007 ssh2",
        f"{iso(20)} h sudo: Failed password for root from 192.0.2.99 port 1 ssh2",             # not sshd
        f"{iso(60 * 25)} h sshd[5]: Failed password for root from 192.0.2.50 port 1 ssh2",     # older than 24 h
        "unparseable sshd line",
        f"{iso(10)} h sshd[6]: Connection closed by 192.0.2.1 port 4008 [preauth]",
    ]
    events = parse_ssh_log(lines, SECURITY_NOW)
    assert {ip: len(t) for ip, t in events.failures.items()} == {"203.0.113.9": 3, "2001:db8::1": 1,
                                                                "198.51.100.1": 1}
    assert events.users["203.0.113.9"] == {"admin", "test"} and events.users["198.51.100.1"] == {"(empty)"}
    assert [user for _, user in events.accepted["192.0.2.1"]] == ["alice"] and "not-an-ip" not in events.accepted


def test_brute_force_sources_uses_a_sliding_window():
    base = SECURITY_NOW - dt.timedelta(hours=2)
    lines = [f"{(base + dt.timedelta(minutes=m)).isoformat()} h sshd[1]: Failed password for root from "
             f"{ip} port {i} ssh2" for i, (ip, m) in enumerate(
                 [("10.0.0.1", m) for m in (0, 9, 18, 27, 36, 45)]          # one every 9 min: 2 per 10 min
                 + [("10.0.0.2", m) for m in (0, 30, 31, 32, 33, 39)])]     # 5 within 9 min
    events = parse_ssh_log(lines, SECURITY_NOW)
    found = brute_force_sources(events, attempts=5, window_minutes=10)
    assert found == {"10.0.0.2": (5, base + dt.timedelta(minutes=30))}
    assert set(brute_force_sources(events, attempts=2, window_minutes=10)) == {"10.0.0.1", "10.0.0.2"}


def test_matches_and_summary():
    finding = Finding("x", "SSH", "PermitRootLogin", "FAIL", "yes", "no", "")
    assert matches(finding, "") and matches(finding, " fail ") and matches(finding, "ssh")
    assert matches(finding, "rootlogin") and matches(finding, "YES") and not matches(finding, "kernel")
    result = ScanResult((finding, Finding("y", "Kernel", "k", "PASS", "1", "1", ""),
                         Finding("z", "Kernel", "k", "INFO", "1", "1", "")))
    assert result.counts == {"FAIL": 1, "WARN": 0, "INFO": 1, "PASS": 1}
    assert result.summary == "1 passed · 0 warnings · 1 failed"


# ---------------------------------------------------------------- the whole scan

def test_full_scan_of_the_fake_host(fake_runner, audit, db, account_files, ufw_conf, host):
    scanner = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host)
    result = scanner.scan()
    found = by_id(result)
    assert result.summary == "15 passed · 5 warnings · 1 failed" and result.counts["INFO"] == 3
    severities = [f.severity for f in result.findings]
    assert severities == sorted(severities, key=["FAIL", "WARN", "INFO", "PASS"].index)
    assert {f.category for f in result.findings} == {"SSH", "Local", "Network", "Accounts", "Kernel", "System"}
    assert all(f.remediation == "" for f in result.findings if f.severity == "PASS")
    assert all(f.remediation for f in result.findings if f.severity in ("FAIL", "WARN"))
    assert found["ssh.permit_root_login"].severity == "FAIL"
    assert found["ssh.permit_root_login"].value == "yes [sshd_config]"
    assert found["ssh.password_authentication"].severity == "PASS"          # the drop-in comes first
    assert found["ssh.brute_force"].value == "203.0.113.9 (6 in 10 min)"
    assert "sudo ufw prepend deny from 203.0.113.9" in found["ssh.brute_force"].remediation
    assert found["ssh.brute_force"].source_ips == ("203.0.113.9",)
    assert found["ssh.failed_logins"].source_ips == ("203.0.113.9", "198.51.100.7")       # most failures first
    assert all(f.source_ips == () for f in result.findings if not f.id.startswith("ssh."))
    assert found["net.sensitive"].value == "MySQL 3306/tcp" and found["net.sensitive"].severity == "WARN"
    assert found["net.listeners"].value == "22/tcp, 80/tcp, 3306/tcp, 68/udp"
    assert found["net.firewall"].severity == "INFO" and "enabled at boot" in found["net.firewall"].value
    assert found["kernel.net.ipv4.ip_forward"].severity == "WARN"
    assert "Docker" in found["kernel.net.ipv4.ip_forward"].rationale
    assert not result.sudo and "sudo is not authenticated" in result.notes[0]
    assert fake_runner.calls == []                                           # nothing run without sudo
    assert scanner.last is result

    (entry,) = audit.recent(module="security")
    assert entry["action"] == "security.scan" and entry["outcome"] == "success"
    assert entry["message"] == result.summary and result.audit_id == entry["id"]
    assert '"FAIL": 1' in entry["details"] and "ssh.permit_root_login" in entry["details"]

    (event,) = SecurityEventRepository(db).recent()
    assert (event["source"], event["event_type"], event["severity"], event["src_ip"], event["count"]) == (
        "authlog", "ssh_bruteforce", "high", "203.0.113.9", 6)
    assert event["username"] == "admin"
    scanner.scan()                                                           # re-scan: no duplicate event
    assert len(SecurityEventRepository(db).recent()) == 1 and len(audit.recent(module="security")) == 2


def test_scan_with_sudo_uses_effective_values(fake_runner, audit, db, account_files, ufw_conf, host):
    fake_runner.script(list(SSHD_EFFECTIVE), stdout="permitrootlogin no\npasswordauthentication no\n"
                       "permitemptypasswords no\nmaxauthtries 3\nx11forwarding no\n")
    fake_runner.script(["ufw", "status"], stdout="Status: active\n")
    result = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host, sudo=True).scan()
    found = by_id(result)
    assert all(found[k].severity == "PASS" for k in ("ssh.permit_root_login", "ssh.max_auth_tries",
                                                      "ssh.x11_forwarding", "net.firewall"))
    assert found["ssh.permit_root_login"].value == "no [effective (sshd -T)]"
    assert found["net.firewall"].value == "active (live)" and result.sudo and result.notes == (
        "Rotated logs (auth.log.1 …) are not read; older events are not counted.",)
    assert (tuple(SSHD_EFFECTIVE), True) in fake_runner.calls and (("ufw", "status"), True) in fake_runner.calls
    assert audit.recent(module="security")[0]["is_privileged"] == 1


def test_sshd_t_failure_falls_back_to_the_files(fake_runner, audit, db, account_files, ufw_conf, host):
    fake_runner.script(list(SSHD_EFFECTIVE), stderr="error", returncode=255, outcome=Outcome.FAILURE)
    result = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host, sudo=True).scan()
    assert by_id(result)["ssh.permit_root_login"].value == "yes [sshd_config]"
    assert any("'sshd -T' failed" in n for n in result.notes)


def test_sshd_not_installed(fake_runner, audit, db, account_files, ufw_conf, host):
    fake_runner.script(list(SSHD_EFFECTIVE), stderr="Command not found: sshd", returncode=None,
                       outcome=Outcome.ERROR)
    (host / "etc/ssh/sshd_config").unlink()
    result = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host, sudo=True).scan()
    found = by_id(result)
    assert found["ssh.installed"].severity == "INFO" and "ssh.permit_root_login" not in found
    assert not any("sshd -T" in n for n in result.notes)
    assert found["acct.sshd_config_mode"].severity == "INFO" and found["acct.sshd_config_mode"].value == "missing"


# ---------------------------------------------------------------- SSH configuration files

@pytest.mark.parametrize("config, expected", [
    ("", {"ssh.permit_root_login": ("WARN", "prohibit-password"), "ssh.password_authentication": ("WARN", "yes"),
          "ssh.permit_empty_passwords": ("PASS", "no"), "ssh.max_auth_tries": ("WARN", "6"),
          "ssh.x11_forwarding": ("PASS", "no")}),
    ("# comment\nPermitRootLogin no # trailing\nPermitEmptyPasswords yes\nMaxAuthTries 4\nMaxAuthTries 9\n"
     "X11Forwarding no\n", {"ssh.permit_root_login": ("PASS", "no"), "ssh.permit_empty_passwords": ("FAIL", "yes"),
                            "ssh.max_auth_tries": ("PASS", "4")}),
    ("MaxAuthTries\nPermitRootLogin \"without-password\"\n",
     {"ssh.max_auth_tries": ("WARN", ""), "ssh.permit_root_login": ("WARN", "without-password")}),
    ("Match Address 10.0.0.0/8\n  PermitRootLogin yes\n", {"ssh.permit_root_login": ("WARN", "prohibit-password")}),
])
def test_sshd_config_parsing(scan, config, expected):
    found = scan(**{"etc/ssh/sshd_config": config})
    for fid, (severity, value) in expected.items():
        assert (found[fid].severity, found[fid].value) == (severity, f"{value} [sshd_config]"), fid


def test_include_files(scan, host):
    (host / "etc/ssh/extra").mkdir(parents=True)
    (host / "etc/ssh/extra/a.conf").write_text("X11Forwarding yes\nMatch User bob\nPermitRootLogin yes\n")
    found = scan(**{"etc/ssh/sshd_config": "Include extra/*.conf /etc/ssh/none/*.conf\nPermitRootLogin no\n"})
    assert found["ssh.x11_forwarding"].severity == "WARN"
    assert found["ssh.permit_root_login"].value == "prohibit-password [sshd_config]"   # stopped at Match


def test_include_depth_is_limited(scan):
    found = scan(**{"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config\nX11Forwarding yes\n"})
    assert found["ssh.x11_forwarding"].severity == "WARN"


def test_unreadable_include_is_a_note(fake_runner, audit, db, account_files, ufw_conf, host):
    if os.geteuid() == 0:
        pytest.skip("root can read any file")
    dropin = host / "etc/ssh/sshd_config.d/50-cloud-init.conf"
    dropin.chmod(0)
    try:
        result = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host).scan()
    finally:
        dropin.chmod(0o644)
    assert any("/etc/ssh/sshd_config.d/50-cloud-init.conf could not be read" in n for n in result.notes)
    assert by_id(result)["ssh.password_authentication"].severity == "WARN"     # its value is missing


# ---------------------------------------------------------------- SSH login monitoring

def test_journal_is_used_when_auth_log_is_unreadable(fake_runner, audit, db, account_files, ufw_conf, host):
    (host / "var/log/auth.log").unlink()
    fake_runner.script(JOURNAL, stdout=f"{iso(5)} h sshd[1]: Failed password for root from 192.0.2.7 port 1 ssh2\n")
    result = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host).scan()
    found = by_id(result)
    assert found["ssh.failed_logins"].value == "1 from 1 address(es): 192.0.2.7 (1)"
    assert "systemd journal" in found["ssh.failed_logins"].rationale
    assert fake_runner.calls == [(tuple(JOURNAL), False), (tuple(AUTH_JOURNAL), False)]


def test_journal_with_sudo_when_unprivileged_read_is_empty(fake_runner, audit, db, account_files, ufw_conf, host):
    (host / "var/log/auth.log").unlink()
    lines = "".join(f"{iso(5 - i * 0.5)} h sshd[1]: Failed password for root from 192.0.2.8 port {i} ssh2\n"
                    for i in range(5))
    calls = []

    def run(argv, *, privileged=False, **kwargs):
        calls.append((tuple(argv), privileged))
        if argv[0] == "journalctl":
            if privileged:
                return fake_runner_result(argv, lines)
            return fake_runner_result(argv, "", "Hint: insufficient permissions to see all entries")
        return fake_runner_result(argv, "")
    fake_runner.run = run
    events = SecurityEventRepository(db)
    result = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host, sudo=True).scan()
    assert (tuple(JOURNAL), False) in calls and (tuple(JOURNAL), True) in calls
    assert by_id(result)["ssh.brute_force"].severity == "WARN"
    assert events.recent()[0]["source"] == "journal"


def fake_runner_result(argv, stdout, stderr=""):
    from pyoctopus.core.results import CommandResult
    return CommandResult(tuple(argv), 0, stdout, stderr, 1, Outcome.SUCCESS)


def test_no_log_source(fake_runner, audit, db, account_files, ufw_conf, host):
    (host / "var/log/auth.log").unlink()
    fake_runner.script(JOURNAL, stderr="denied", returncode=1, outcome=Outcome.FAILURE)
    result = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host).scan()
    found = by_id(result)
    assert found["ssh.logins"].severity == "INFO" and "adm group" in found["ssh.logins"].remediation
    assert "ssh.brute_force" not in found and any("No SSH log could be read" in n for n in result.notes)


def test_quiet_log_passes(scan):
    found = scan(**{"var/log/auth.log": ""})
    assert (found["ssh.failed_logins"].severity, found["ssh.failed_logins"].value) == ("PASS", "0 from 0 address(es)")
    assert found["ssh.brute_force"].severity == "PASS"


def test_login_after_a_burst_is_a_possible_compromise(scan, db):
    burst = [f"{iso(30 - i)} h sshd[1]: Failed password for alice from 203.0.113.5 port {i} ssh2" for i in range(5)]
    log = "\n".join([f"{iso(120)} h sshd[1]: Accepted password for bob from 203.0.113.5 port 9 ssh2",   # before
                     *burst, f"{iso(20)} h sshd[1]: Accepted password for alice from 203.0.113.5 port 7 ssh2"])
    found = scan(**{"var/log/auth.log": log})
    brute = found["ssh.brute_force"]
    assert brute.severity == "FAIL" and "SUCCEEDED from 203.0.113.5 (users: alice)" in brute.rationale
    assert "change its password" in brute.remediation and brute.source_ips == ("203.0.113.5",)
    (event,) = SecurityEventRepository(db).recent()
    assert (event["event_type"], event["severity"]) == ("ssh_bruteforce_login", "critical")


def test_login_before_a_burst_is_not_a_compromise(scan):
    burst = [f"{iso(30 - i)} h sshd[1]: Failed password for alice from 203.0.113.5 port {i} ssh2" for i in range(5)]
    log = "\n".join([f"{iso(120)} h sshd[1]: Accepted password for alice from 203.0.113.5 port 9 ssh2", *burst])
    assert scan(**{"var/log/auth.log": log})["ssh.brute_force"].severity == "WARN"


def test_thresholds_come_from_the_settings(fake_runner, audit, db, account_files, ufw_conf, host):
    scanner = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host,
                           thresholds=Thresholds(failed_ssh_attempts=2, failed_ssh_window_minutes=5))
    found = by_id(scanner.scan())
    assert found["ssh.brute_force"].value == "198.51.100.7 (2 in 5 min), 203.0.113.9 (6 in 5 min)"


# ---------------------------------------------------------------- network

def test_live_firewall_inactive_and_sensitive_ports_fail(fake_runner, audit, db, account_files, ufw_conf, host):
    fake_runner.script(["ufw", "status"], stdout="Status: inactive\n")
    found = by_id(make_scanner(fake_runner, audit, db, account_files, ufw_conf, host, sudo=True).scan())
    assert (found["net.firewall"].severity, found["net.firewall"].value) == ("FAIL", "inactive (live)")
    assert found["net.sensitive"].severity == "FAIL" and "not active" in found["net.sensitive"].rationale


def test_firewall_disabled_at_boot(fake_runner, audit, db, account_files, ufw_conf, host):
    ufw_conf.write_text("ENABLED=no\n")
    found = by_id(make_scanner(fake_runner, audit, db, account_files, ufw_conf, host).scan())
    assert (found["net.firewall"].severity, found["net.firewall"].value) == ("FAIL", "disabled at boot "
                                                                             "(live state not read)")
    assert "'t'" in found["net.firewall"].remediation


def test_ufw_not_installed(fake_runner, audit, db, account_files, tmp_path, host):
    found = by_id(make_scanner(fake_runner, audit, db, account_files, tmp_path / "missing.conf", host).scan())
    assert found["net.firewall"].severity == "WARN" and "apt install ufw" in found["net.firewall"].remediation
    assert "not installed" in found["net.firewall"].rationale


@pytest.mark.parametrize("defaults, severity, value", [
    ('DEFAULT_INPUT_POLICY="ACCEPT"\n', "FAIL", "allow"),
    ('DEFAULT_INPUT_POLICY="REJECT"\n', "PASS", "reject"),
    ('DEFAULT_INPUT_POLICY="weird"\n', "INFO", "unknown"),
    ("# no policy\n", "INFO", "unknown"),
    (None, "INFO", "unknown"),
])
def test_default_incoming_policy(scan, defaults, severity, value):
    found = scan(**{"etc/default/ufw": defaults})
    assert (found["net.default_incoming"].severity, found["net.default_incoming"].value) == (severity, value)


def test_listeners(scan):
    many = "header\n" + "".join(f" {i}: 00000000:{port:04X} 00000000:0000 0A x\n"
                                for i, port in enumerate(range(8000, 8014)))
    found = scan(**{"proc/net/tcp": many, "proc/net/tcp6": None, "proc/net/udp": None, "proc/net/udp6": None})
    assert found["net.listeners"].value.endswith("+2 more") and found["net.sensitive"].severity == "PASS"
    found = scan(**{"proc/net/tcp": None, "proc/net/tcp6": None, "proc/net/udp": None, "proc/net/udp6": None})
    assert found["net.listeners"].severity == "INFO" and found["net.listeners"].value == "unavailable"
    assert "net.sensitive" not in found


# ---------------------------------------------------------------- accounts and file permissions

def test_extra_uid0_and_system_shells(scan):
    passwd = FAKE_PASSWD + "toor:x:0:0::/root:/bin/bash\ngames:x:5:60::/usr/games:/bin/sh\n"
    found = scan(passwd=passwd)
    assert (found["acct.uid0"].severity, found["acct.uid0"].value) == ("FAIL", "toor")
    assert "usermod --uid" in found["acct.uid0"].remediation
    assert (found["acct.system_shells"].severity, found["acct.system_shells"].value) == ("WARN", "games")


def test_unreadable_account_database(fake_runner, audit, db, account_files, ufw_conf, host):
    account_files["passwd"].unlink()
    found = by_id(make_scanner(fake_runner, audit, db, account_files, ufw_conf, host).scan())
    assert found["acct.passwd"].severity == "INFO" and "acct.uid0" not in found


def test_file_permissions(fake_runner, audit, db, account_files, ufw_conf, host):
    (host / "etc/shadow").chmod(0o644)
    (host / "etc/passwd").chmod(0o666)
    found = by_id(make_scanner(fake_runner, audit, db, account_files, ufw_conf, host).scan())
    assert found["acct.shadow_mode"].severity == "FAIL" and "readable by everyone" in found["acct.shadow_mode"].value
    assert "writable by group or others" in found["acct.passwd_mode"].value
    assert "sudo chmod 0644 -- /etc/passwd" in found["acct.passwd_mode"].remediation
    assert "sudo chown root:shadow -- /etc/shadow" in found["acct.shadow_mode"].remediation


def test_missing_account_files(scan):
    found = scan(**{"etc/shadow": None, "etc/passwd": None})
    assert (found["acct.shadow_mode"].severity, found["acct.passwd_mode"].severity) == ("WARN", "FAIL")


def test_wrong_owner_and_symlink(fake_runner, audit, db, account_files, ufw_conf, host):
    (host / "etc/shadow").unlink()
    (host / "etc/shadow").symlink_to(host / "etc/passwd")
    scanner = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host)
    scanner.owner_uid = os.getuid() + 1
    found = by_id(scanner.scan())
    assert "not owned by root" in found["acct.passwd_mode"].value
    assert "not a regular file" in found["acct.shadow_mode"].value


def test_unreadable_metadata_is_info(fake_runner, audit, db, account_files, ufw_conf, host):
    for relative in ("etc/ssh/sshd_config", "etc/ssh/sshd_config.d/50-cloud-init.conf"):
        (host / relative).unlink()
    (host / "etc/ssh/sshd_config.d").rmdir()
    (host / "etc/ssh").rmdir()
    (host / "etc/ssh").write_text("not a directory")
    found = by_id(make_scanner(fake_runner, audit, db, account_files, ufw_conf, host).scan())
    assert found["acct.sshd_config_mode"].severity == "INFO"
    assert found["acct.sshd_config_mode"].value.startswith("unreadable")
    assert found["ssh.installed"].severity == "INFO"


# ---------------------------------------------------------------- kernel and AppArmor

@pytest.mark.parametrize("relative, value, fid, severity", [
    ("proc/sys/kernel/randomize_va_space", "0", "kernel.kernel.randomize_va_space", "FAIL"),
    ("proc/sys/kernel/randomize_va_space", "1", "kernel.kernel.randomize_va_space", "WARN"),
    ("proc/sys/fs/protected_symlinks", "0", "kernel.fs.protected_symlinks", "FAIL"),
    ("proc/sys/fs/protected_hardlinks", "0", "kernel.fs.protected_hardlinks", "FAIL"),
    ("proc/sys/net/ipv4/conf/all/accept_redirects", "1", "kernel.net.ipv4.conf.all.accept_redirects", "WARN"),
    ("proc/sys/net/ipv4/ip_forward", "0", "kernel.net.ipv4.ip_forward", "PASS"),
    ("proc/sys/net/ipv4/ip_forward", None, "kernel.net.ipv4.ip_forward", "INFO"),
])
def test_kernel_settings(scan, relative, value, fid, severity):
    found = scan(**{relative: value if value is None else value + "\n"})
    assert found[fid].severity == severity
    if severity in ("FAIL", "WARN"):
        assert "sudo tee -a /etc/sysctl.d/99-pyoctopus.conf" in found[fid].remediation


@pytest.mark.parametrize("value, severity, shown", [("N\n", "WARN", "disabled"), (None, "WARN", "not available")])
def test_apparmor(scan, value, severity, shown):
    found = scan(**{"sys/module/apparmor/parameters/enabled": value})
    assert (found["system.apparmor"].severity, found["system.apparmor"].value) == (severity, shown)


def test_paths_never_leave_the_root(fake_runner, audit, db, account_files, ufw_conf, host):
    scanner = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host)
    assert scanner.path("/etc/shadow") == host / "etc/shadow"
    assert scanner._shown(host / "etc/ssh/x.conf") == "/etc/ssh/x.conf"
    assert scanner._shown(Path("/elsewhere/x")) == "/elsewhere/x"


def test_a_scan_that_fails_part_way_is_audited_as_an_error(fake_runner, audit, db, account_files, ufw_conf, host,
                                                             monkeypatch):
    scanner = make_scanner(fake_runner, audit, db, account_files, ufw_conf, host)
    monkeypatch.setattr(scanner, "_kernel", lambda: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        scanner.scan()
    (entry,) = audit.recent(module="security")
    assert entry["outcome"] == "error" and "ZeroDivisionError" in entry["message"] and scanner.last is None


def test_compromised_sources_come_first(scan):
    def burst(ip, start):
        return [f"{iso(start - i)} h sshd[1]: Failed password for root from {ip} port {i} ssh2" for i in range(5)]
    log = "\n".join([*burst("198.51.100.1", 40), *burst("203.0.113.5", 30),
                     f"{iso(20)} h sshd[1]: Accepted password for root from 203.0.113.5 port 7 ssh2"])
    brute = scan(**{"var/log/auth.log": log})["ssh.brute_force"]
    assert brute.source_ips == ("203.0.113.5", "198.51.100.1") and "prepend deny from 203.0.113.5" in brute.remediation
