"""sudo credentials that expire while PyOctopus runs, and the read-only 'sudo -n -l -U USER' listing.

Nothing here runs sudo: CommandRunner gets a fake run_process, everything else uses FakeRunner.
"""

import subprocess

import pytest

from pyoctopus.core.command_rules import sudo_list
from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.results import CommandResult, Outcome
from pyoctopus.core.runner import CommandRunner, _sudo_refused
from pyoctopus.services.accounts import SudoRules, parse_sudo_list
from pyoctopus.services.security_audit import SSHD_EFFECTIVE

EXPIRED = "sudo: a password is required\n"
EXPIRED_RS = "sudo: interactive authentication is required\n"


def completed(argv, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def runner(answer, *, euid=1000):
    calls = []

    def run_process(argv, **kwargs):
        calls.append((list(argv), kwargs))
        if isinstance(answer, BaseException):
            raise answer
        return answer(argv) if callable(answer) else answer
    r = CommandRunner(euid=euid, which=lambda name, path=None: f"/usr/bin/{name}", run_process=run_process)
    return r, calls


# ---------------------------------------------------------------- the runner reports sudo's refusal

@pytest.mark.parametrize("stderr", [EXPIRED, EXPIRED_RS, "sudo: a terminal is required to read the password\n"])
def test_a_refused_privileged_command_calls_the_listener_once(stderr):
    r, _ = runner(completed([], 1, "", stderr))
    told = []
    r.on_sudo_refused = lambda: told.append(1)
    result = r.run(["systemctl", "is-active", "--", "ssh.service"], privileged=True)
    assert result.outcome is Outcome.DENIED and told == [1]


def test_other_results_do_not_call_the_listener():
    told = []
    for answer, privileged in ((completed([], 1, "", EXPIRED), False),          # not run through sudo
                               (completed([], 1, "", "Failed to restart: unit not found"), True),
                               (completed([], 0, "active\n"), True)):
        r, _ = runner(answer)
        r.on_sudo_refused = lambda: told.append(1)
        r.run(["systemctl", "is-active", "--", "ssh.service"], privileged=privileged)
    r, _ = runner(completed([], 1, "", EXPIRED), euid=0)                         # root: sudo is not used
    r.on_sudo_refused = lambda: told.append(1)
    r.run(["systemctl", "is-active", "--", "ssh.service"], privileged=True)
    assert told == []


def test_without_a_listener_and_with_a_failing_one(caplog):
    r, _ = runner(completed([], 1, "", EXPIRED))
    assert r.on_sudo_refused is None
    assert r.run(["true"], privileged=True).outcome is Outcome.DENIED

    def broken():
        raise RuntimeError("listener bug")
    r.on_sudo_refused = broken
    result = r.run(["true"], privileged=True)                    # the command's own result is kept
    assert result.outcome is Outcome.DENIED and "listener failed" in caplog.text


def test_credentials_only_markers():
    target = "sudo: User bob is not allowed to run sudo on host.\n"
    assert _sudo_refused(target) and not _sudo_refused(target, credentials_only=True)
    assert _sudo_refused(EXPIRED_RS, credentials_only=True)
    assert not _sudo_refused("User bob is not allowed to run sudo on host.\n")      # no "sudo:" prefix


# ---------------------------------------------------------------- the 'sudo -n -l -U USER' shape

@pytest.mark.parametrize("args", [
    [], ["-l"], ["-l", "-U"], ["-U", "-l", "alice"], ["-ll", "-U", "alice"], ["-l", "-u", "alice"],
    ["-l", "-U", "alice", "true"], ["-l", "-U", "alice", "--"], ["-l", "-U", "Alice"], ["-l", "-U", " alice"],
    ["-l", "-U", "-x"], ["-l", "-U", "al ice"], ["-l", "-U", "a;id"], ["-l", "-U", ""], ["-v"], ["-k"],
    ["-l", "-U", "a" * 33],
])
def test_refused_sudo_list_shapes(args):
    with pytest.raises(CommandNotAllowed):
        sudo_list(args)


def test_sudo_is_still_not_a_command_of_run():
    r, calls = runner(completed([], 0))
    for privileged in (False, True):
        with pytest.raises(CommandNotAllowed):
            r.run(["sudo", "-l", "-U", "alice"], privileged=privileged)
    assert calls == []


def test_list_sudo_rules_runs_exactly_the_reviewed_command():
    out = "User alice may run the following commands on host:\n    (ALL : ALL) ALL\n"
    r, calls = runner(completed([], 0, out))
    result = r.list_sudo_rules("alice")
    assert calls[0][0] == ["sudo", "-n", "-l", "-U", "alice"]
    kwargs = calls[0][1]
    assert kwargs["shell"] is False and kwargs["stdin"] is subprocess.DEVNULL and kwargs["timeout"] == 10
    assert kwargs["env"] == CommandRunner.environment()
    assert result.ok and result.privileged and result.stdout == out
    with pytest.raises(CommandNotAllowed):
        r.list_sudo_rules("alice; id")
    assert len(calls) == 1


def test_list_sudo_rules_outcomes():
    told = []
    r, _ = runner(completed([], 1, "", EXPIRED_RS))
    r.on_sudo_refused = lambda: told.append(1)
    assert r.list_sudo_rules("alice").outcome is Outcome.DENIED and told == [1]
    # The listed user is refused: that says nothing about the administrator's credentials.
    r, _ = runner(completed([], 1, "", "sudo: User bob is not allowed to run sudo on host.\n"))
    r.on_sudo_refused = lambda: told.append(2)
    assert r.list_sudo_rules("bob").outcome is Outcome.FAILURE and told == [1]
    r, _ = runner(completed([], 1, "", EXPIRED), euid=0)
    r.on_sudo_refused = lambda: told.append(3)
    assert r.list_sudo_rules("bob").outcome is Outcome.FAILURE and told == [1]
    r, _ = runner(subprocess.TimeoutExpired(["sudo"], 10))
    assert r.list_sudo_rules("bob").outcome is Outcome.TIMEOUT
    r, _ = runner(OSError("boom"))
    assert r.list_sudo_rules("bob").outcome is Outcome.ERROR
    missing = CommandRunner(euid=1000, which=lambda name, path=None: None, run_process=lambda *a, **k: 1 / 0)
    result = missing.list_sudo_rules("bob")
    assert result.outcome is Outcome.ERROR and "Command not found: sudo" in result.stderr


# ---------------------------------------------------------------- parsing 'sudo -l -U USER'

CLASSIC = """\
Matching Defaults entries for alice on msdClient:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin, use_pty

User alice may run the following commands on msdClient:
    (ALL : ALL) ALL
    (root) NOPASSWD: /usr/bin/systemctl restart nginx.service
"""


def test_parse_classic_and_sudo_rs_listings():
    assert parse_sudo_list(CLASSIC, "alice") == SudoRules(True, (
        "(ALL : ALL) ALL", "(root) NOPASSWD: /usr/bin/systemctl restart nginx.service"))
    rs = "User root may run the following commands on msdClient:\n\t(ALL:ALL) ALL\n"
    assert parse_sudo_list(rs, "root") == SudoRules(True, ("(ALL:ALL) ALL",))
    assert parse_sudo_list("User bob is not allowed to run sudo on msdClient.\n", "bob") == SudoRules(False)
    assert parse_sudo_list("\nsudo: User bob is not allowed to run sudo on h.", "bob") == SudoRules(False)
    assert parse_sudo_list("User carol may run the following commands on h:\n", "carol") == SudoRules(True, ())


def test_parse_rejects_unexpected_listings():
    assert parse_sudo_list("", "alice") is None
    assert parse_sudo_list("sudo: something else\n", "alice") is None
    assert parse_sudo_list(CLASSIC, "bob") is None                        # another user's listing
    assert parse_sudo_list("User alice is not allowed to run sudo on h.\n", "bob") is None
    text = CLASSIC + "Another section:\n    not a rule\n"
    assert parse_sudo_list(text, "alice").rules[-1].startswith("(root) NOPASSWD")


# ---------------------------------------------------------------- AccountReader.sudo_rules

def script_list(fake_runner, user, *, stdout="", stderr="", returncode=0, outcome=Outcome.SUCCESS):
    fake_runner.responses[("sudo", "-l", "-U", user)] = CommandResult(
        ("sudo", "-l", "-U", user), returncode, stdout, stderr, 1, outcome)


def test_sudo_rules_reads(fake_runner, account_reader):
    assert account_reader.sudo_rules("alice", False).error == "needs sudo (press 'a')"
    assert fake_runner.calls == []
    script_list(fake_runner, "alice", stdout=CLASSIC)
    read = account_reader.sudo_rules("alice", True)
    assert read.error is None and read.values["rules"].rules[0] == "(ALL : ALL) ALL"
    assert fake_runner.calls[-1] == (("sudo", "-l", "-U", "alice"), True)
    script_list(fake_runner, "bob", stderr="sudo: User bob is not allowed to run sudo on h.\n", returncode=1,
                outcome=Outcome.FAILURE)
    assert account_reader.sudo_rules("bob", True).values["rules"] == SudoRules(False)


def test_sudo_rules_errors(fake_runner, account_reader):
    script_list(fake_runner, "alice", stderr=EXPIRED_RS, returncode=1, outcome=Outcome.DENIED)
    assert "sudo credentials expired" in account_reader.sudo_rules("alice", True).error
    script_list(fake_runner, "bob", stderr="sudo: unknown failure\n", returncode=1, outcome=Outcome.FAILURE)
    assert account_reader.sudo_rules("bob", True).error == "'sudo -l -U bob' failed: sudo: unknown failure"
    script_list(fake_runner, "carol", stdout="Surprise!\n")
    assert account_reader.sudo_rules("carol", True).error == "Unexpected output from 'sudo -l -U carol'."
    assert "is not allowed" in account_reader.sudo_rules("Bad Name", True).error
    script_list(fake_runner, "dave", stdout=CLASSIC.replace("alice", "dave"), returncode=1,
                outcome=Outcome.FAILURE)                                  # rules, but sudo failed: not trusted
    assert account_reader.sudo_rules("dave", True).error.startswith("'sudo -l -U dave' failed")


# ---------------------------------------------------------------- AppContext marks sudo as expired

def test_context_marks_sudo_expired_once(app_context, fake_runner):
    told = []
    app_context.sudo_lost_listeners.append(lambda: told.append(app_context.sudo_available))
    app_context.set_sudo_cached(True)
    assert fake_runner.on_sudo_refused == app_context.sudo_refused
    fake_runner.script(["ufw", "status", "verbose"], stderr=EXPIRED_RS, returncode=1, outcome=Outcome.DENIED)
    fake_runner.run(["ufw", "status", "verbose"], privileged=True)
    assert not app_context.sudo_available and told == [False]
    assert app_context.privileges.label == "user (sudo not authenticated)"
    fake_runner.run(["ufw", "status", "verbose"], privileged=True)            # already expired: told once
    assert told == [False]


def test_context_ignores_refusals_it_cannot_attribute(app_context, fake_runner):
    told = []
    app_context.sudo_lost_listeners.append(lambda: told.append(1))
    app_context.set_sudo_cached(True)
    fake_runner.script(["ufw", "status", "verbose"], stderr="ERROR: problem", returncode=1, outcome=Outcome.DENIED)
    fake_runner.run(["ufw", "status", "verbose"], privileged=True)            # DENIED, but not sudo's words
    fake_runner.script(["true"], stderr=EXPIRED, returncode=1, outcome=Outcome.DENIED)
    fake_runner.run(["true"])                                                  # not through sudo
    assert app_context.sudo_available and told == []
    fake_runner.root = True
    app_context.privileges = app_context.privileges.__class__(**{**app_context.privileges.__dict__, "is_root": True})
    app_context.sudo_refused()
    assert app_context.sudo_available and told == []


def test_a_scan_during_which_sudo_expires_says_so(app_context, fake_runner):
    app_context.set_sudo_cached(True)
    fake_runner.script(list(SSHD_EFFECTIVE), stderr=EXPIRED_RS, returncode=1, outcome=Outcome.DENIED)
    result = app_context.security_scanner.scan()
    assert not result.sudo and not app_context.sudo_available
    assert any("sudo credentials expired during the scan" in n for n in result.notes)
    entry = app_context.audit.recent(module="security")[0]
    assert entry["outcome"] == "success"


def test_a_refusal_inside_the_live_firewall_read_does_not_deadlock(app_context, fake_runner):
    # The reader holds its lock around 'ufw status'; the refusal invalidates that same cache.
    import threading
    app_context.set_sudo_cached(True)
    fake_runner.script(["ufw", "status"], stderr=EXPIRED_RS, returncode=1, outcome=Outcome.DENIED)
    answer = []
    worker = threading.Thread(target=lambda: answer.append(app_context.firewall.live(True)), daemon=True)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive(), "live() deadlocked on its own lock"
    assert answer[0].state is None and "sudo refused" in answer[0].detail
    assert not app_context.sudo_available
    assert app_context.firewall.live(app_context.sudo_available).detail.endswith("(press 'a').")
