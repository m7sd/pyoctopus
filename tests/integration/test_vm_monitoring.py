"""Stage 3 checks against the real system. Run ONLY on the isolated evaluation VM (see tests/conftest.py).

These compare PyOctopus readings with standard Linux tools and terminate a
harmless process that the test itself starts. No other process is signalled.
"""

import os
import subprocess

import pytest

from pyoctopus.core.runner import CommandRunner
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import migrate
from pyoctopus.services.audit import AuditService
from pyoctopus.services.firewall_status import UfwStatusReader
from pyoctopus.services.monitoring import ProcessTerminator, SystemMonitor
from pyoctopus.services.service_status import ServiceStatusReader

pytestmark = pytest.mark.vm


@pytest.fixture
def monitor():
    return SystemMonitor(CommandRunner())


def free_bytes():
    out = subprocess.run(["free", "-b"], capture_output=True, text=True, check=True).stdout.splitlines()
    fields = out[1].split()
    return int(fields[1]), int(fields[-1])          # total, available


def test_memory_matches_free(monitor):
    total, available = free_bytes()
    mem = monitor.memory()
    assert mem.total == total
    assert abs(mem.available - available) / total < 0.05


def test_root_disk_matches_df(monitor):
    out = subprocess.run(["df", "-B1", "--output=size,used,avail", "/"], capture_output=True, text=True,
                         check=True).stdout.splitlines()[1].split()
    size, used, avail = map(int, out)
    disk = monitor.root_disk()
    assert disk.total == size
    assert abs(disk.used - used) < 50 * 1024 ** 2          # files may change between the two reads
    assert abs(disk.free - avail) < 50 * 1024 ** 2


def test_sessions_detect_current_login(monitor):
    stats = monitor.sessions()
    assert stats.error is None, stats.error
    login = os.environ.get("SUDO_USER") or os.environ.get("USER")
    assert login in {s.user for s in stats.sessions}


def test_ufw_configured_state_is_read_without_sudo():
    configured = UfwStatusReader(CommandRunner()).configured()
    assert configured.state in {"enabled", "disabled"}, configured.detail


def test_terminate_self_started_sleep(tmp_path):
    child = subprocess.Popen(["sleep", "300"])
    try:
        db = Database(tmp_path / "vm.db")
        migrate(db)
        audit = AuditService(db, actor="vm-test")
        terminator = ProcessTerminator(CommandRunner(), audit)
        create_time = SystemMonitor(CommandRunner()).ps.Process(child.pid).create_time()
        plan = terminator.prepare(child.pid, create_time)
        assert plan.method == "psutil"
        result = terminator.terminate(plan)
        child.wait(timeout=5)                      # reap so the zombie disappears
        assert result.ok, result.message
        assert audit.recent(1)[0]["outcome"] == "success"
        db.close()
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def test_service_overview_matches_systemctl():
    """systemd-journald always runs. ssh.service is not checked: with socket activation (Ubuntu 24.04)
    it only runs while an SSH connection exists, so it is inactive when testing from the VM console."""
    overview = ServiceStatusReader(CommandRunner()).overview()
    assert overview.error is None
    assert "systemd-journald.service" in overview.running
    out = subprocess.run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend",
                          "--no-pager", "--plain"], capture_output=True, text=True, check=True).stdout
    running = [line.split()[0] for line in out.splitlines() if line.split() and line.split()[0].endswith(".service")]
    assert set(overview.running) == set(running)
