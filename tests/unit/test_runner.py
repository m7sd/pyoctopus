import subprocess

import pytest

from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.results import Outcome
from pyoctopus.core.runner import SAFE_PATH, CommandRunner


class Recorder:
    """Stands in for subprocess.run and records exactly how it was called."""

    def __init__(self, returncode=0, stdout="", stderr="", raises=None):
        self.returncode, self.stdout, self.stderr, self.raises = returncode, stdout, stderr, raises
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if self.raises:
            raise self.raises
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, self.stderr)


def which_all(name, path=None):
    return f"/usr/bin/{name}"


def make_runner(recorder, *, euid=1000, which=which_all, allowed=("systemctl", "true")):
    return CommandRunner(allowed, euid=euid, which=which, run_process=recorder)


def test_success_uses_argument_list_without_shell():
    rec = Recorder(stdout="active\n")
    result = make_runner(rec).run(["systemctl", "is-active", "--", "ssh.service"])
    argv, kwargs = rec.calls[0]
    assert argv == ["systemctl", "is-active", "--", "ssh.service"]
    assert kwargs["shell"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["env"] == {"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C"}
    assert kwargs["timeout"] == 15.0
    assert result.ok and result.outcome is Outcome.SUCCESS
    assert result.stdout == "active\n"
    assert result.argv == ("systemctl", "is-active", "--", "ssh.service")


def test_privileged_command_is_prefixed_with_non_interactive_sudo():
    rec = Recorder()
    result = make_runner(rec).run(["systemctl", "restart", "--", "ssh.service"], privileged=True)
    assert rec.calls[0][0] == ["sudo", "-n", "--", "systemctl", "restart", "--", "ssh.service"]
    assert rec.calls[0][1]["timeout"] == 60.0
    assert result.privileged


def test_root_does_not_use_sudo():
    rec = Recorder()
    make_runner(rec, euid=0).run(["systemctl", "restart", "--", "ssh.service"], privileged=True)
    assert rec.calls[0][0] == ["systemctl", "restart", "--", "ssh.service"]


@pytest.mark.parametrize("argv", [[], ["rm", "-rf", "/"], ["/usr/bin/systemctl", "status"], ["bash", "-c", "id"],
                                  ["systemctl", 5]])
def test_disallowed_commands_raise_and_never_execute(argv):
    rec = Recorder()
    with pytest.raises(CommandNotAllowed):
        make_runner(rec).run(argv)
    assert rec.calls == []


def test_missing_binary_returns_error_result():
    rec = Recorder()
    result = make_runner(rec, which=lambda name, path=None: None).run(["systemctl", "--version"])
    assert result.outcome is Outcome.ERROR
    assert "not found" in result.stderr
    assert result.returncode is None
    assert rec.calls == []


def test_missing_sudo_for_privileged_command():
    rec = Recorder()
    which = lambda name, path=None: None if name == "sudo" else f"/usr/bin/{name}"
    result = make_runner(rec, which=which).run(["systemctl", "stop", "--", "x.service"], privileged=True)
    assert result.outcome is Outcome.ERROR
    assert "sudo" in result.stderr


def test_timeout_is_reported():
    rec = Recorder(raises=subprocess.TimeoutExpired(["systemctl"], 2))
    result = make_runner(rec).run(["systemctl", "--version"], timeout=2)
    assert result.outcome is Outcome.TIMEOUT
    assert "timed out after 2 seconds" in result.stderr


def test_permission_error_is_denied():
    rec = Recorder(raises=PermissionError("no"))
    assert make_runner(rec).run(["systemctl", "--version"]).outcome is Outcome.DENIED


def test_os_error_is_error():
    rec = Recorder(raises=OSError("exec format error"))
    assert make_runner(rec).run(["systemctl", "--version"]).outcome is Outcome.ERROR


def test_non_zero_exit_is_failure():
    rec = Recorder(returncode=3, stderr="inactive")
    result = make_runner(rec).run(["systemctl", "is-active", "--", "x.service"])
    assert result.outcome is Outcome.FAILURE
    assert result.returncode == 3


@pytest.mark.parametrize("stderr", [
    "sudo: a password is required\n",                      # classic sudo
    "sudo: interactive authentication is required\n",      # sudo-rs (Ubuntu 25.10+)
    "sudo: a terminal is required to read the password\n",
    "sudo: alice is not in the sudoers file.\n",
])
def test_sudo_refusal_is_denied(stderr):
    rec = Recorder(returncode=1, stderr=stderr)
    result = make_runner(rec).run(["true"], privileged=True)
    assert result.outcome is Outcome.DENIED


def test_sudo_like_text_from_unprivileged_command_is_plain_failure():
    rec = Recorder(returncode=1, stderr="sudo: a password is required")
    assert make_runner(rec).run(["true"]).outcome is Outcome.FAILURE


def test_input_text_is_passed_and_stdin_not_devnull():
    rec = Recorder()
    make_runner(rec).run(["systemctl", "--version"], input_text="data")
    kwargs = rec.calls[0][1]
    assert kwargs["input"] == "data"
    assert kwargs["stdin"] is None


def test_refresh_sudo_credentials_runs_sudo_v_on_terminal():
    rec = Recorder()
    assert make_runner(rec).refresh_sudo_credentials() is True
    argv, kwargs = rec.calls[0]
    assert argv == ["sudo", "-v"]
    assert "capture_output" not in kwargs


def test_refresh_sudo_credentials_failure():
    assert make_runner(Recorder(returncode=1)).refresh_sudo_credentials() is False
    assert make_runner(Recorder(raises=subprocess.TimeoutExpired(["sudo"], 120))).refresh_sudo_credentials() is False


def test_output_is_decoded_as_utf8_with_replacement():
    rec = Recorder()
    make_runner(rec).run(["systemctl", "--version"])
    kwargs = rec.calls[0][1]
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"


def test_real_invalid_utf8_output_does_not_crash():
    """Regression: bytes such as 0xFF in output used to raise UnicodeDecodeError."""
    result = CommandRunner(["printf"]).run(["printf", "ok\\377\\n"])
    assert result.ok
    assert result.stdout == "ok�\n"


def test_real_valid_utf8_output_is_preserved():
    result = CommandRunner(["printf"]).run(["printf", "café ✓"])
    assert result.stdout == "café ✓"


@pytest.mark.parametrize("argv", [["systemctl", "status", "a\x00b"], ["true\x00"], ["systemctl", "\x00"]])
def test_nul_bytes_rejected_before_execution(argv):
    """Regression: an embedded NUL used to escape as ValueError from subprocess."""
    rec = Recorder()
    with pytest.raises(CommandNotAllowed, match="NUL"):
        make_runner(rec).run(argv)
    assert rec.calls == []


def test_real_nul_byte_raises_controlled_error():
    with pytest.raises(CommandNotAllowed):
        CommandRunner(["true"]).run(["true", "a\x00b"])


def test_nul_rejected_for_privileged_commands_too():
    rec = Recorder()
    with pytest.raises(CommandNotAllowed):
        make_runner(rec).run(["systemctl", "stop", "x\x00"], privileged=True)
    assert rec.calls == []


def test_nul_rejection_is_audited_as_error(audit):
    runner = make_runner(Recorder())
    with pytest.raises(CommandNotAllowed):
        with audit.record(module="services", action="service.stop", privileged=True) as entry:
            entry.finish(runner.run(["systemctl", "stop", "x\x00"], privileged=True))
    row = audit.repo.get(entry.id)
    assert row["outcome"] == "error"
    assert "NUL" in row["message"]


def test_real_runner_executes_allowlisted_true():
    """Runs the harmless 'true' binary for real to prove the default wiring works."""
    result = CommandRunner(["true"]).run(["true"])
    assert result.ok and result.returncode == 0


# ---- Stage 8.2: re-authenticated interactive commands ('sudo -k -- passwd -- USER')

PASSWD_ALLOWED = ("passwd", "true")


def test_sudo_requires_password_probe():
    rec = Recorder(returncode=1, stderr="sudo: a password is required\n")
    runner = make_runner(rec, allowed=PASSWD_ALLOWED)
    assert runner.sudo_requires_password() is True
    argv, kwargs = rec.calls[0]
    assert argv == ["sudo", "-n", "-k", "--", "true"] and kwargs["capture_output"] is True
    assert kwargs["stdin"] is subprocess.DEVNULL and kwargs["shell"] is False and kwargs["timeout"] == 10
    sudo_rs = Recorder(returncode=1, stderr="sudo: interactive authentication is required\n")
    assert make_runner(sudo_rs).sudo_requires_password() is True


@pytest.mark.parametrize("recorder, expected", [
    (Recorder(returncode=0), False),                                    # NOPASSWD: sudo did not ask
    (Recorder(returncode=1, stderr="something else\n"), None),
    (Recorder(raises=subprocess.TimeoutExpired(["sudo"], 10)), None),
    (Recorder(raises=OSError("boom")), None),
])
def test_sudo_requires_password_answers(recorder, expected):
    assert make_runner(recorder).sudo_requires_password() is expected


def test_sudo_requires_password_as_root_or_without_sudo():
    rec = Recorder()
    assert make_runner(rec, euid=0).sudo_requires_password() is False
    assert make_runner(rec, which=lambda name, path=None: None).sudo_requires_password() is None
    assert rec.calls == []


def test_run_reauthenticated_is_attached_to_the_terminal():
    rec = Recorder(returncode=0)
    result = make_runner(rec, allowed=PASSWD_ALLOWED).run_reauthenticated(["passwd", "--", "alice"])
    argv, kwargs = rec.calls[0]
    assert argv == ["sudo", "-k", "--", "passwd", "--", "alice"]
    assert "capture_output" not in kwargs and "input" not in kwargs and "stdin" not in kwargs   # the real tty
    assert kwargs["shell"] is False and kwargs["env"]["PATH"] == SAFE_PATH and kwargs["timeout"] == 300
    assert result.ok and result.privileged and result.argv == tuple(argv) and result.stdout == result.stderr == ""


@pytest.mark.parametrize("recorder, outcome", [
    (Recorder(returncode=1), Outcome.FAILURE),
    (Recorder(raises=subprocess.TimeoutExpired(["sudo"], 300)), Outcome.TIMEOUT),
    (Recorder(raises=KeyboardInterrupt()), Outcome.CANCELLED),
    (Recorder(raises=OSError("no tty")), Outcome.ERROR),
])
def test_run_reauthenticated_outcomes(recorder, outcome):
    result = make_runner(recorder, allowed=PASSWD_ALLOWED).run_reauthenticated(["passwd", "--", "alice"])
    assert result.outcome is outcome and not result.ok


def test_run_reauthenticated_missing_commands():
    result = make_runner(Recorder(), allowed=PASSWD_ALLOWED,
                         which=lambda name, path=None: None).run_reauthenticated(["passwd", "--", "alice"])
    assert result.outcome is Outcome.ERROR and "Command not found: sudo, passwd" in result.stderr


@pytest.mark.parametrize("argv", [
    [], ["passwd"], ["passwd", "alice"], ["passwd", "--", "root"], ["passwd", "--", "Alice"],
    ["passwd", "--status", "--all"], ["passwd", "--", "alice", "extra"], ["passwd", "-d", "--", "alice"],
    ["true"], ["systemctl", "--", "x"], ["/usr/bin/passwd", "--", "alice"], ["passwd", "--", "al\x00ice"],
    ["passwd", "--", 7],
])
def test_run_reauthenticated_refuses_other_shapes(argv):
    rec = Recorder()
    with pytest.raises(CommandNotAllowed):
        make_runner(rec, allowed=(*PASSWD_ALLOWED, "systemctl")).run_reauthenticated(argv)
    assert rec.calls == []


def test_run_reauthenticated_needs_the_allowlist_and_a_non_root_user():
    rec = Recorder()
    with pytest.raises(CommandNotAllowed):
        make_runner(rec, allowed=("true",)).run_reauthenticated(["passwd", "--", "alice"])
    with pytest.raises(CommandNotAllowed, match="root"):
        make_runner(rec, euid=0, allowed=PASSWD_ALLOWED).run_reauthenticated(["passwd", "--", "alice"])
    assert rec.calls == []
