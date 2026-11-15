"""Runs real commands. Only executed on the isolated evaluation VM (see tests/conftest.py)."""

import pytest

from pyoctopus.core.runner import CommandRunner

pytestmark = pytest.mark.vm


def test_systemctl_reachable():
    result = CommandRunner().run(["systemctl", "--version"])
    assert result.ok and "systemd" in result.stdout


def test_privileged_noop_with_cached_sudo():
    result = CommandRunner().run(["true"], privileged=True)
    assert result.ok, "run 'sudo -v' before the VM test suite"
