"""Firewall Management (Stage 6.1) against the real UFW. Run ONLY on the isolated VM, after 'sudo -v'.

Read-only: these read the firewall, build plans and check refusals, but never execute a change.
The VM guide (step 0) enabled UFW with an OpenSSH rule, which these tests rely on.
"""

import subprocess

import pytest

from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.runner import CommandRunner
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import migrate
from pyoctopus.db.repositories import FirewallActionRepository
from pyoctopus.services.audit import AuditService
from pyoctopus.services.firewall_admin import FirewallAdmin

pytestmark = pytest.mark.vm


@pytest.fixture
def admin(tmp_path):
    db = Database(tmp_path / "audit.db")
    migrate(db)
    yield FirewallAdmin(CommandRunner(), AuditService(db, actor="vm-test"), FirewallActionRepository(db),
                        sudo_available=lambda: True)
    db.close()


def real_status():
    return subprocess.run(["sudo", "-n", "ufw", "status"], capture_output=True, text=True, check=True,
                          env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).stdout


def test_snapshot_matches_ufw(admin):
    snap = admin.snapshot()
    assert snap.error is None
    assert snap.active == ("Status: active" in real_status())
    assert snap.defaults.get("incoming") in ("deny", "reject", "allow")
    assert snap.ssh_ports is not None                                  # read from 'sshd -T' (or () if absent)
    assert any(r.allows_ssh(snap.effective_ssh_ports) for r in snap.rules)      # the step 0 OpenSSH rule


def test_plans_on_the_real_firewall_without_running_them(admin):
    snap = admin.snapshot()
    toggle = admin.plan_toggle()
    assert toggle.plan is not None and toggle.plan.action == ("disable" if snap.active else "enable")
    duplicate = admin.plan_add("allow", "22", "tcp") if any(r.to.startswith("22/tcp") for r in snap.rules) else None
    if duplicate is not None:
        assert "already exists" in duplicate.decision.reasons[0]
    if snap.active:
        ssh = [r for r in snap.rules if r.allows_ssh(snap.effective_ssh_ports) and not r.v6]
        if len(ssh) == 1:
            assert "last rule allowing SSH" in admin.plan_delete(ssh[0].number).decision.reasons[0]
    assert admin.audit.recent() == []                                   # nothing executed or recorded


def test_refused_shapes_never_reach_ufw():
    runner = CommandRunner()
    for argv in (["ufw", "reset"], ["ufw", "--force", "reset"], ["ufw", "default", "allow"],
                 ["ufw", "allow", "22"], ["ufw", "delete", "1"], ["ufw", "logging", "off"]):
        with pytest.raises(CommandNotAllowed):
            runner.run(argv, privileged=True)
