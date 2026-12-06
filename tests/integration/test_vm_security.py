"""Security (Stage 7.1) against the real host. Run ONLY on the isolated VM, after 'sudo -v'.

Read-only: the scan reads /etc, /proc, /sys and the SSH log and runs 'sshd -T', 'ufw status' and
possibly 'journalctl'; it changes nothing. The audit trail and events go to a temporary database.
"""

import os
import stat
import subprocess

import pytest

from pyoctopus.config import Thresholds
from pyoctopus.core.command_rules import JOURNALCTL_SSH
from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.runner import CommandRunner
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import migrate
from pyoctopus.db.repositories import SecurityEventRepository
from pyoctopus.services.accounts import AccountReader
from pyoctopus.services.audit import AuditService
from pyoctopus.services.firewall_status import UfwStatusReader
from pyoctopus.services.security_audit import SecurityScanner

pytestmark = pytest.mark.vm


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "audit.db")
    migrate(database)
    yield database
    database.close()


def scanner(db, sudo):
    runner = CommandRunner()
    return SecurityScanner(runner, AuditService(db, actor="vm-test"), SecurityEventRepository(db),
                           AccountReader(runner), UfwStatusReader(runner), sudo_available=lambda: sudo,
                           thresholds=Thresholds())


def fingerprint():
    """Metadata of the files a scan could conceivably touch: it must not change."""
    paths = ["/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config", "/etc/default/ufw", "/etc/ufw/ufw.conf"]
    return {p: (st.st_mode, st.st_uid, st.st_size, st.st_mtime_ns) for p in paths
            if (st := _stat(p)) is not None}


def _stat(path):
    try:
        return os.stat(path)
    except OSError:
        return None


def test_scan_with_sudo_reads_the_real_host(db):
    before = fingerprint()
    result = scanner(db, sudo=True).scan()
    found = {f.id: f for f in result.findings}
    assert fingerprint() == before
    assert result.sudo and "effective (sshd -T)" in found["ssh.permit_root_login"].value
    live = subprocess.run(["sudo", "-n", "ufw", "status"], capture_output=True, text=True, check=True,
                          env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).stdout
    assert found["net.firewall"].value == ("active (live)" if "Status: active" in live else "inactive (live)")
    with open("/proc/sys/kernel/randomize_va_space") as f:
        assert found["kernel.kernel.randomize_va_space"].value == f.read().strip()
    shadow = os.stat("/etc/shadow")
    assert found["acct.shadow_mode"].value.startswith(f"{stat.S_IMODE(shadow.st_mode):04o} uid {shadow.st_uid}")
    assert "ssh.failed_logins" in found or "ssh.logins" in found
    assert {f.category for f in result.findings} == {"SSH", "Network", "Accounts", "Kernel", "System", "Local"}
    (entry,) = AuditService(db, actor="vm-test").recent(module="security")
    assert entry["action"] == "security.scan" and entry["message"] == result.summary


def test_scan_without_sudo_needs_no_privileges(db):
    result = scanner(db, sudo=False).scan()
    found = {f.id: f for f in result.findings}
    assert not result.sudo
    if os.path.exists("/etc/ssh/sshd_config"):
        assert found["ssh.permit_root_login"].value.endswith("[sshd_config]")
    assert any("sudo is not authenticated" in n for n in result.notes)


def test_journalctl_maintenance_is_refused():
    runner = CommandRunner()
    for argv in (["journalctl", "--vacuum-time=1s"], ["journalctl", "--rotate"], ["journalctl", "--flush"],
                 ["journalctl", *JOURNALCTL_SSH, "--follow"]):
        with pytest.raises(CommandNotAllowed):
            runner.run(argv, privileged=True)


# ---- Stage 7.2: blocking an address. Plans only: nothing is executed on the VM firewall.

def test_plan_block_ip_against_the_live_firewall(db):
    from pyoctopus.db.repositories import FirewallActionRepository
    from pyoctopus.services.firewall_admin import FirewallAdmin
    from pyoctopus.services.firewall_policy import ssh_client_addresses

    audit = AuditService(db, actor="vm-test")
    admin = FirewallAdmin(CommandRunner(), audit, FirewallActionRepository(db), sudo_available=lambda: True)
    before = subprocess.run(["sudo", "-n", "ufw", "status", "numbered"], capture_output=True, text=True, check=True,
                            env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).stdout

    plan = admin.plan_block_ip("203.0.113.250").plan                    # TEST-NET-3: never a real host
    assert plan is not None and plan.argv == ("ufw", "prepend", "deny", "from", "203.0.113.250")
    assert plan.before.error is None and any("first among the IPv4 rules" in w for w in plan.warnings)
    v6 = admin.plan_block_ip("2001:db8::250")
    assert v6.plan is not None or "IPV6=no" in v6.decision.reasons[0]
    for address, reason in (("127.0.0.1", "loopback"), ("10.0.0.0/8", "is a network"), ("any", "Invalid IP")):
        assert reason in admin.plan_block_ip(address).decision.reasons[0]
    for client in ssh_client_addresses(os.environ):                      # run it from an SSH session
        assert "your own SSH connection" in admin.plan_block_ip(client).decision.reasons[0]
    assert admin.plan_block_ip("198.51.100.250", active_ssh_client_ip="198.51.100.250").plan is None

    after = subprocess.run(["sudo", "-n", "ufw", "status", "numbered"], capture_output=True, text=True, check=True,
                           env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).stdout
    assert after == before and audit.recent() == []                     # nothing executed or recorded


def test_bad_block_shapes_never_reach_ufw():
    runner = CommandRunner()
    for argv in (["ufw", "insert", "1", "deny", "from", "203.0.113.250"], ["ufw", "prepend", "deny", "from", "::1"],
                 ["ufw", "prepend", "deny", "from", "0.0.0.0/0"], ["ufw", "prepend", "allow", "from", "203.0.113.250"]):
        with pytest.raises(CommandNotAllowed):
            runner.run(argv, privileged=True)
