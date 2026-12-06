"""Local authentication failures (su, sudo, console, login screen) in the Security scan. The log lines
follow the real formats of Ubuntu's su, sudo, sudo-rs (via PAM), login and GDM; everything reads a
fake host tree and a FakeRunner: nothing on this machine is read or run."""

import datetime as dt

import pytest

from pyoctopus.config import Thresholds
from pyoctopus.core.command_rules import JOURNALCTL_AUTH, JOURNALCTL_SSH
from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.results import Outcome
from pyoctopus.core.runner import CommandRunner
from pyoctopus.db.repositories import SecurityEventRepository
from pyoctopus.services.security_audit import NO_ADDRESS, LocalFailure, bursts, parse_local_auth_log
from tests.conftest import SECURITY_NOW, make_security_root
from tests.unit.test_security_audit import by_id, fake_runner_result, make_scanner

SSH_JOURNAL = ("journalctl", *JOURNALCTL_SSH)
AUTH_JOURNAL = ("journalctl", *JOURNALCTL_AUTH)


def at(minutes_ago: float) -> str:
    return (SECURITY_NOW - dt.timedelta(minutes=minutes_ago)).isoformat(timespec="microseconds")


def pam(minutes_ago, service="su-l", ruser="test1", user="msd", logname="msd", rhost="", tty="/dev/pts/2",
        program="su"):
    return (f"{at(minutes_ago)} host {program}: pam_unix({service}:auth): authentication failure; logname={logname} "
            f"uid=1001 euid=0 tty={tty} ruser={ruser} rhost={rhost}  user={user}")


def failed_su(minutes_ago, source="test1", target="msd"):
    return f"{at(minutes_ago)} host su[46589]: FAILED SU (to {target}) {source} on pts/2"


def sudo_incorrect(minutes_ago, user="msd", attempts=3):
    word = "attempt" if attempts == 1 else "attempts"
    return (f"{at(minutes_ago)} host sudo:      {user} : {attempts} incorrect password {word} ; TTY=pts/1 ; "
            "PWD=/home/msd ; USER=root ; COMMAND=/usr/bin/true")


def parse(lines):
    return parse_local_auth_log(lines, SECURITY_NOW)


def summary(failures):
    return [(f.service, f.source, f.target) for f in failures]


# ---------------------------------------------------------------- the parser

def test_su_attempts_are_counted_once():
    # su logs a PAM line and then its own FAILED SU line for each attempt (as on the evaluation host).
    lines = [pam(5), failed_su(4.97), pam(4.5), failed_su(4.47)]
    assert summary(parse(lines)) == [("su", "test1", "msd")] * 2


def test_failed_su_without_a_pam_line_still_counts():
    # e.g. PAM logging to another facility: su's own message is then the only record of the attempt
    assert summary(parse([failed_su(3)])) == [("su", "test1", "msd")]
    # a PAM line older than the pairing window belongs to an earlier attempt
    assert len(parse([pam(30), failed_su(3)])) == 2
    # a PAM line for another user or account is a different attempt
    assert len(parse([pam(4, ruser="bob"), failed_su(3)])) == 2


def test_sudo_failures_via_pam_and_sudos_own_summary():
    pam_sudo = [pam(5 - i * 0.1, service="sudo", ruser="msd", user="msd", program="sudo") for i in range(3)]
    assert summary(parse(pam_sudo)) == [("sudo", "msd", "msd")] * 3
    assert len(parse([*pam_sudo, sudo_incorrect(4.5)])) == 3               # the summary repeats the PAM lines
    assert len(parse([pam_sudo[0], sudo_incorrect(4.5)])) == 3             # one logged by PAM, two only by sudo
    assert len(parse([sudo_incorrect(4.5)])) == 3                          # sudo's summary alone
    assert len(parse([sudo_incorrect(4.5, attempts=1)])) == 1
    assert parse([pam_sudo[0]])[0].pair == "msd"                           # own password: shown once


def test_services_and_anonymous_sources():
    lines = [pam(9, service="gdm-password", ruser="", logname="", tty="/dev/tty1", program="gdm-password]"),
             pam(8, service="login", ruser="", logname="", tty="/dev/tty3", program="login[7]"),
             pam(7, service="polkit-1", ruser="", logname="", program="polkit-agent-helper-1[9]"),
             pam(6, service="sudo-i", ruser="", logname="carol", user="carol", program="sudo")]
    assert summary(parse(lines)) == [("gdm-password", "(login screen)", "msd"), ("login", "(text console)", "msd"),
                                     ("polkit-1", "(unknown)", "msd"), ("sudo", "carol", "carol")]
    assert LocalFailure(SECURITY_NOW, "su", "test1", "msd").pair == "test1 -> msd"


def test_missing_target_is_unknown():
    line = f"{at(2)} host su: pam_unix(su:auth): authentication failure; logname=msd uid=1000 ruser=msd rhost="
    assert summary(parse([line])) == [("su", "msd", "(unknown)")]


def test_ssh_network_old_and_unrelated_lines_are_ignored():
    lines = [
        # SSH: counted by the SSH monitoring, not here (new and old OpenSSH process names)
        pam(5, service="sshd", ruser="", logname="", rhost="127.0.0.1", tty="ssh", program="sshd-session[1]"),
        pam(5, service="sshd", ruser="", logname="", rhost="203.0.113.9", tty="ssh", program="sshd[2]"),
        f"{at(5)} host sshd-session[1]: PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh "
        "ruser= rhost=127.0.0.1  user=test1",
        # another network login (a remote host is named)
        pam(4, service="dovecot", ruser="", rhost="198.51.100.2", program="auth"),
        # older than 24 hours, and lines without a time
        pam(60 * 25), failed_su(60 * 25), sudo_incorrect(60 * 25),
        "garbage authentication failure; user=msd", "FAILED SU (to msd) test1 on pts/2",
        # successful su / sudo and session lines
        f"{at(3)} host su: pam_unix(su-l:session): session opened for user msd(uid=1000) by test1(uid=1001)",
        f"{at(3)} host sudo: msd : TTY=/dev/pts/1 ; PWD=/home/msd ; USER=root ; COMMAND=/usr/bin/true",
        f"{at(3)} host sudo: pam_unix(sudo:auth): conversation failed",
    ]
    assert parse(lines) == []


def test_journal_and_traditional_timestamps():
    journal = ("2026-11-18T11:55:00+0000 host.example su: pam_unix(su-l:auth): authentication failure; "
               "logname=msd uid=1001 euid=0 tty=/dev/pts/2 ruser=test1 rhost=  user=msd")
    syslog = ("Nov 18 11:50:00 host su[4]: FAILED SU (to root) bob on pts/0")
    found = parse([journal, syslog])
    assert summary(found) == [("su", "bob", "root"), ("su", "test1", "msd")]          # oldest first


def test_the_failures_of_the_evaluation_host_in_order():
    # The exact shapes seen on the evaluation VM: five su attempts in both directions.
    lines = []
    for i, (source, target) in enumerate([("test1", "msd")] * 4 + [("msd", "test1")]):
        lines += [pam(10 - i, ruser=source, user=target), failed_su(10 - i - 0.03, source, target)]
    found = parse(lines)
    assert [f.pair for f in found] == ["test1 -> msd"] * 4 + ["msd -> test1"]
    assert found == sorted(found, key=lambda f: f.time)


def test_bursts_by_key():
    times = [SECURITY_NOW - dt.timedelta(minutes=m) for m in (30, 9, 8, 7, 6, 5)]
    assert bursts({"test1": times}, 5, 10) == {"test1": (5, times[1])}
    assert bursts({"test1": times}, 6, 10) == {}
    assert bursts({"test1": times}, 6, 30) == {"test1": (6, times[0])}


# ---------------------------------------------------------------- the journal shape

def test_the_auth_journal_shape_is_allowed_and_nothing_else():
    runner = CommandRunner()
    assert runner.build_argv(list(AUTH_JOURNAL), True) == ["sudo", "-n", "--", *AUTH_JOURNAL]
    for args in (["SYSLOG_FACILITY=4", *JOURNALCTL_AUTH[2:]], [*JOURNALCTL_AUTH, "--follow"],
                 ["SYSLOG_FACILITY=0", "SYSLOG_FACILITY=10", *JOURNALCTL_AUTH[2:]],
                 [*JOURNALCTL_AUTH[:2], "--since=-48h", *JOURNALCTL_AUTH[3:]], ["_COMM=su", *JOURNALCTL_AUTH[2:]]):
        with pytest.raises(CommandNotAllowed):
            runner.build_argv(["journalctl", *args], True)


# ---------------------------------------------------------------- the scan

@pytest.fixture
def host(tmp_path):
    return make_security_root(tmp_path / "host")


@pytest.fixture
def scan(fake_runner, audit, db, account_files, ufw_conf, host):
    def run(log=None, *, sudo=False, **kwargs):
        if log is not None:
            make_security_root(host, **{"var/log/auth.log": "\n".join(log) + "\n"})
        return make_scanner(fake_runner, audit, db, account_files, ufw_conf, host, sudo=sudo, **kwargs).scan()
    return run


def test_no_local_failures_passes(scan):
    found = by_id(scan())                                    # the default fake log has only SSH lines
    failed, repeated = found["local.failed_logins"], found["local.repeated_failures"]
    assert (failed.severity, failed.value, failed.category) == ("PASS", "0 by 0 user(s)", "Local")
    assert (repeated.severity, repeated.value) == ("PASS", "none")
    assert repeated.expected == "no user with 5+ failures within 10 min"
    assert failed.remediation == repeated.remediation == ""
    assert not failed.blockable and not repeated.blockable and failed.source_ips == ()
    assert "/var/log/auth.log" in failed.rationale and "By program" not in failed.rationale


def test_isolated_failures_are_info(scan, db):
    log = [pam(9), failed_su(8.97), pam(8), failed_su(7.97), pam(3, ruser="test2"),
           pam(2, service="sudo", ruser="msd", user="msd", program="sudo")]
    result = scan(log)
    failed = by_id(result)["local.failed_logins"]
    assert failed.severity == "INFO"
    assert failed.value == "4 by 3 user(s): test1 -> msd (2), msd (1), test2 -> msd (1)"
    assert "By program: su 3, sudo 1." in failed.rationale
    assert "press 'l'" in failed.remediation and "'d' to delete" in failed.remediation
    assert NO_ADDRESS in failed.remediation and failed.source_ips == ()
    assert by_id(result)["local.repeated_failures"].severity == "PASS"
    assert SecurityEventRepository(db).recent(event_type="local_auth_failures") == []
    assert by_id(result)["ssh.failed_logins"].severity == "PASS"           # this log has no SSH failures
    assert result.counts["INFO"] == 3 and result.notes.count(
        "Rotated logs (auth.log.1 …) are not read; older events are not counted.") == 1


def test_five_failures_by_one_user_within_ten_minutes_warn(scan, db):
    log = [line for i in range(5) for line in (pam(9 - i), failed_su(9 - i - 0.03))]
    log += [pam(8, ruser="test1", user="root")]
    result = scan(log)
    repeated = by_id(result)["local.repeated_failures"]
    assert (repeated.severity, repeated.value) == ("WARN", "test1 (6 in 10 min)")
    assert "password guessing from inside the host" in repeated.rationale
    assert "Check what test1 is doing (who; last test1; ps -u test1)" in repeated.remediation
    assert "User & Access (3)" in repeated.remediation and NO_ADDRESS in repeated.remediation
    assert repeated.source_ips == () and not repeated.blockable
    assert by_id(result)["local.failed_logins"].value == "6 by 1 user(s): test1 -> msd (5), test1 -> root (1)"
    (event,) = SecurityEventRepository(db).recent(event_type="local_auth_failures")
    assert (event["source"], event["severity"], event["username"], event["src_ip"], event["count"]) == (
        "authlog", "medium", "test1", None, 6)
    assert event["message"] == "6 failed local logins within 10 min; accounts tried: msd, root"
    scan(log)                                                # re-scanning the same log adds no duplicate
    assert len(SecurityEventRepository(db).recent(event_type="local_auth_failures")) == 1


def test_failures_spread_out_stay_info(scan):
    found = by_id(scan([pam(60 * i) for i in range(6)]))
    assert found["local.failed_logins"].value == "6 by 1 user(s): test1 -> msd (6)"
    assert found["local.repeated_failures"].severity == "PASS"


def test_threshold_follows_the_ssh_setting(scan):
    log = [pam(3), pam(2), pam(1)]
    assert by_id(scan(log))["local.repeated_failures"].severity == "PASS"
    found = by_id(scan(log, thresholds=Thresholds(failed_ssh_attempts=3, failed_ssh_window_minutes=5)))
    assert found["local.repeated_failures"].value == "test1 (3 in 5 min)"


def test_guessing_at_the_login_screen(scan):
    log = [pam(5 - i * 0.2, service="gdm-password", ruser="", logname="", tty="/dev/tty1",
               program="gdm-password]", user="alice") for i in range(5)]
    repeated = by_id(scan(log))["local.repeated_failures"]
    assert repeated.value == "(login screen) (5 in 10 min)"
    assert "console or login screen is guessing passwords (accounts tried: alice)" in repeated.remediation
    assert "ps -u" not in repeated.remediation and NO_ADDRESS in repeated.remediation


def test_a_named_user_is_named_first_in_the_remediation(scan):
    screen = [pam(5 - i * 0.2, service="gdm-password", ruser="", logname="", program="gdm") for i in range(5)]
    repeated = by_id(scan(screen + [pam(4 - i * 0.2, ruser="zed") for i in range(5)]))["local.repeated_failures"]
    assert repeated.value == "(login screen) (5 in 10 min), zed (5 in 10 min)"
    assert "Check what zed is doing" in repeated.remediation


def test_journal_fallback(scan, host, fake_runner):
    (host / "var/log/auth.log").unlink()
    journal = "\n".join([pam(3), pam(2), failed_su(1.97)]) + "\n"
    fake_runner.script(list(AUTH_JOURNAL), stdout=journal)
    result = scan()
    failed = by_id(result)["local.failed_logins"]
    assert failed.value == "2 by 1 user(s): test1 -> msd (2)" and "the systemd journal" in failed.rationale
    assert fake_runner.calls == [(SSH_JOURNAL, False), (AUTH_JOURNAL, False)]
    assert not any("Rotated" in n for n in result.notes)


def test_journal_fallback_with_sudo(scan, host, fake_runner, db):
    (host / "var/log/auth.log").unlink()
    lines = "\n".join(pam(5 - i * 0.5) for i in range(5)) + "\n"
    calls = []

    def run(argv, *, privileged=False, **kwargs):
        calls.append((tuple(argv), privileged))
        if tuple(argv) == AUTH_JOURNAL and privileged:
            return fake_runner_result(argv, lines)
        if argv[0] == "journalctl":
            return fake_runner_result(argv, "", "Hint: insufficient permissions to see all entries")
        return fake_runner_result(argv, "")
    fake_runner.run = run
    result = scan(sudo=True)
    assert (AUTH_JOURNAL, False) in calls and (AUTH_JOURNAL, True) in calls
    assert by_id(result)["local.repeated_failures"].severity == "WARN"
    (event,) = SecurityEventRepository(db).recent(event_type="local_auth_failures")
    assert event["source"] == "journal"


def test_unreadable_logs(scan, host, fake_runner):
    (host / "var/log/auth.log").unlink()
    for shape in (SSH_JOURNAL, AUTH_JOURNAL):
        fake_runner.script(list(shape), stderr="denied", returncode=1, outcome=Outcome.FAILURE)
    result = scan()
    found = by_id(result)
    failed = found["local.failed_logins"]
    assert (failed.severity, failed.value) == ("INFO", "unavailable") and "adm group" in failed.remediation
    assert "local.repeated_failures" not in found and not failed.blockable
    assert [n for n in result.notes if "log could be read" in n] == [
        "No SSH log could be read: /var/log/auth.log is unreadable (join the adm group) and the journal needs "
        "the systemd-journal group or sudo."]


def test_only_the_auth_journal_unreadable(scan, host, fake_runner):
    (host / "var/log/auth.log").unlink()
    fake_runner.script(list(AUTH_JOURNAL), stderr="denied", returncode=1, outcome=Outcome.FAILURE)
    result = scan()
    assert by_id(result)["local.failed_logins"].value == "unavailable"
    assert by_id(result)["ssh.failed_logins"].severity == "PASS" and result.notes[1:] == ()
