"""Service Management (Stage 5.1) against the real systemd. Run ONLY on the isolated VM.

Read-only and non-disruptive: these list units, read states and build plans, but never run a
start/stop/restart/enable/disable. Plans are built with sudo_available=True only to reach the policy
checks; ServiceAdmin.plan runs no privileged command.
"""

import subprocess

import pytest

from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.runner import CommandRunner
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import migrate
from pyoctopus.services.audit import AuditService
from pyoctopus.services.service_admin import ServiceAdmin
from pyoctopus.services.service_policy import ServiceState

pytestmark = pytest.mark.vm


@pytest.fixture
def admin(tmp_path):
    db = Database(tmp_path / "audit.db")
    migrate(db)
    yield ServiceAdmin(CommandRunner(), AuditService(db, actor="vm-test"), sudo_available=lambda: True)
    db.close()


def test_listing_matches_systemctl(admin):
    listing = admin.list_services()
    assert listing.error is None and listing.notes == ()
    rows = {r.unit: r for r in listing.services}
    assert rows["systemd-journald.service"].active == "active"
    out = subprocess.run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager",
                          "--plain"], capture_output=True, text=True, check=True).stdout
    loaded = {line.split()[0] for line in out.splitlines() if line.split() and line.split()[0].endswith(".service")}
    assert loaded <= set(rows)
    assert any(r.boot == "disabled" for r in listing.services) or any(r.boot == "enabled" for r in listing.services)


def test_state_and_status_of_a_core_unit(admin):
    state = admin.state("systemd-journald.service")
    assert isinstance(state, ServiceState) and state.load == "loaded" and state.active == "active"
    assert state.main_pid > 0 and state.fragment
    assert "systemd-journald.service" in admin.status_text("systemd-journald.service")


def test_policy_on_real_states_without_running_anything(admin):
    assert "protected service" in admin.plan("stop", "systemd-journald.service").decision.reasons[0]
    assert "already active" in admin.plan("start", "systemd-journald.service").decision.reasons[0]
    assert "cannot be enabled" in admin.plan("enable", "systemd-journald.service").decision.reasons[0]
    assert "not loaded" in admin.plan("start", "pyoctopus-no-such-unit.service").decision.reasons[0]
    assert admin.audit.recent() == []                                   # nothing was executed or recorded


def test_refused_shapes_never_reach_systemctl():
    runner = CommandRunner()
    for argv in (["systemctl", "mask", "--", "cron.service"], ["systemctl", "daemon-reload"],
                 ["systemctl", "isolate", "--", "rescue.target"], ["systemctl", "start", "--", "*.service"]):
        with pytest.raises(CommandNotAllowed):
            runner.run(argv, privileged=True)
