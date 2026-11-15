from pyoctopus.core.results import Outcome
from pyoctopus.core.runner import DEFAULT_ALLOWED_COMMANDS, CommandRunner
from pyoctopus.services.service_status import LIST_COMMAND, ServiceStatusReader, parse_list_units

PLAIN = """\
cron.service                  loaded active running Regular background program processing daemon
ssh.service                   loaded active running OpenBSD Secure Shell server
nginx.service                 loaded failed failed  A high performance web server
"""


def test_parse_running_and_failed():
    overview = parse_list_units(PLAIN)
    assert overview.running == ("cron.service", "ssh.service")
    assert overview.failed == ("nginx.service",)
    assert overview.running_count == 2 and overview.failed_count == 1


def test_parse_accepts_the_failed_marker_of_older_systemd():
    overview = parse_list_units("● apache2.service loaded failed failed Apache\n"
                                "  cron.service loaded active running Cron\n")
    assert overview.failed == ("apache2.service",) and overview.running == ("cron.service",)


def test_parse_ignores_malformed_and_foreign_lines():
    text = ("\n"
            "garbage\n"
            "cron.service loaded\n"                       # too few fields
            "user@1000.slice loaded active active Slice\n"  # not a service
            "0 loaded units listed.\n")
    overview = parse_list_units(text)
    assert overview.running == () and overview.failed == () and overview.error is None


def test_empty_output_means_no_running_services():
    overview = parse_list_units("")
    assert overview.running_count == 0 and overview.failed_count == 0


def test_reader_runs_the_fixed_unprivileged_command(fake_runner):
    fake_runner.script(list(LIST_COMMAND), stdout=PLAIN)
    overview = ServiceStatusReader(fake_runner).overview()
    assert fake_runner.calls == [(LIST_COMMAND, False)]
    assert overview.failed == ("nginx.service",)


def test_command_is_accepted_by_the_real_allowlist():
    runner = CommandRunner(DEFAULT_ALLOWED_COMMANDS, euid=1000)
    assert runner.build_argv(list(LIST_COMMAND), privileged=False) == list(LIST_COMMAND)


def test_reader_caches_for_ten_seconds(fake_runner):
    now = [100.0]
    reader = ServiceStatusReader(fake_runner, clock=lambda: now[0])
    reader.overview()
    now[0] += 9.9
    reader.overview()
    assert len(fake_runner.calls) == 1
    now[0] += 0.2
    reader.overview()
    assert len(fake_runner.calls) == 2


def test_missing_systemctl_is_unavailable_not_zero(fake_runner):
    fake_runner.script(list(LIST_COMMAND), returncode=None, stderr="Command not found: systemctl",
                       outcome=Outcome.ERROR)
    overview = ServiceStatusReader(fake_runner).overview()
    assert overview.running_count is None and overview.failed_count is None
    assert "Command not found: systemctl" in overview.error


def test_system_without_systemd(fake_runner):
    fake_runner.script(list(LIST_COMMAND), returncode=1, outcome=Outcome.FAILURE,
                       stderr="System has not been booted with systemd as init system (PID 1). Can't operate.\n"
                              "Failed to connect to bus: Host is down")
    assert "systemd is not running" in ServiceStatusReader(fake_runner).overview().error


def test_timeout_and_other_failures(fake_runner):
    fake_runner.script(list(LIST_COMMAND), returncode=None, outcome=Outcome.TIMEOUT)
    assert "timed out" in ServiceStatusReader(fake_runner).overview().error
    fake_runner.script(list(LIST_COMMAND), returncode=1, outcome=Outcome.FAILURE, stderr="boom\nsecond line")
    assert ServiceStatusReader(fake_runner).overview().error == "Service list unavailable: boom"
    fake_runner.script(list(LIST_COMMAND), returncode=3, outcome=Outcome.FAILURE)
    assert ServiceStatusReader(fake_runner).overview().error == "Service list unavailable: exit code 3"
