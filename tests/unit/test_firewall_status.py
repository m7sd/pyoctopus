import os

import pytest

from pyoctopus.core.results import Outcome
from pyoctopus.services.firewall_status import UfwStatusReader, parse_ufw_conf, parse_ufw_status

STATUS_ARGV = ["ufw", "status"]


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def reader(fake_runner, ufw_conf):
    return UfwStatusReader(fake_runner, conf_path=ufw_conf, clock=Clock())


@pytest.mark.parametrize("text, expected", [
    ("ENABLED=yes\n", "enabled"),
    ("# c\nENABLED=no\nLOGLEVEL=low\n", "disabled"),
    ('ENABLED="yes"\n', "enabled"),
    ("  ENABLED = YES\n", "enabled"),
    ("ENABLED=maybe\n", None),
    ("LOGLEVEL=low\n", None),
])
def test_parse_ufw_conf(text, expected):
    assert parse_ufw_conf(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("Status: active\n\nTo                         Action      From\n22/tcp  ALLOW  Anywhere\n", "active"),
    ("Status: inactive\n", "inactive"),
    ("ERROR: You need to be root to run this script\n", None),
    ("", None),
])
def test_parse_ufw_status(text, expected):
    assert parse_ufw_status(text) == expected


def test_configured_state(reader, ufw_conf):
    assert reader.configured().state == "enabled"
    ufw_conf.write_text("ENABLED=no\n")
    configured = reader.configured()
    assert configured.state == "disabled" and "boot" in configured.detail


def test_configured_ufw_not_installed(fake_runner, tmp_path):
    configured = UfwStatusReader(fake_runner, conf_path=tmp_path / "missing.conf").configured()
    assert configured.state is None and "not installed" in configured.detail


def test_configured_invalid_file(reader, ufw_conf):
    ufw_conf.write_text("LOGLEVEL=low\n")
    assert reader.configured().state is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read files regardless of mode")
def test_configured_unreadable(reader, ufw_conf):
    ufw_conf.chmod(0)
    try:
        configured = reader.configured()
        assert configured.state is None and "Cannot read" in configured.detail
    finally:
        ufw_conf.chmod(0o644)


def test_live_without_sudo_never_runs_a_command(reader, fake_runner):
    live = reader.live(sudo_available=False)
    assert live.state is None and "press 'a'" in live.detail
    assert fake_runner.calls == []


def test_live_with_sudo_runs_only_ufw_status_privileged(reader, fake_runner):
    fake_runner.script(STATUS_ARGV, stdout="Status: active\n")
    live = reader.live(sudo_available=True)
    assert live.state == "active"
    assert fake_runner.calls == [(tuple(STATUS_ARGV), True)]


def test_configured_and_live_can_differ(reader, fake_runner):
    fake_runner.script(STATUS_ARGV, stdout="Status: inactive\n")
    assert reader.configured().state == "enabled"
    assert reader.live(sudo_available=True).state == "inactive"


@pytest.mark.parametrize("outcome, stderr, expected", [
    (Outcome.DENIED, "sudo: interactive authentication is required", "sudo refused"),
    (Outcome.TIMEOUT, "Command timed out after 10 seconds", "timed out"),
    (Outcome.ERROR, "Command not found: ufw", "Command not found: ufw"),
    (Outcome.FAILURE, "ERROR: problem running iptables", "problem running iptables"),
])
def test_live_failures_are_unavailable(reader, fake_runner, outcome, stderr, expected):
    fake_runner.script(STATUS_ARGV, returncode=None if outcome in (Outcome.TIMEOUT, Outcome.ERROR) else 1,
                       stderr=stderr, outcome=outcome)
    live = reader.live(sudo_available=True)
    assert live.state is None and expected in live.detail


def test_live_unexpected_output(reader, fake_runner):
    fake_runner.script(STATUS_ARGV, stdout="Statut : actif\n")
    assert "Unexpected output" in reader.live(sudo_available=True).detail


def test_live_status_is_cached_and_invalidated(reader, fake_runner):
    fake_runner.script(STATUS_ARGV, stdout="Status: active\n")
    reader.live(True)
    reader.live(True)
    assert len(fake_runner.calls) == 1
    reader.invalidate()
    reader.live(True)
    assert len(fake_runner.calls) == 2
    reader._clock.now += 31
    reader.live(True)
    assert len(fake_runner.calls) == 3
