"""Stage 8.2 on the real system. Run ONLY on the isolated evaluation VM, after 'sudo -v'.

* Groups: a temporary group named pyotest-<6 random characters> is created and deleted with the real
  groupadd / groupdel; the cleanup removes it only if the test itself created it.
* Passwords: setting one needs a person at the keyboard (sudo and passwd prompt on the terminal), so it
  is checked manually (see the review notes). Here only the non-interactive parts are checked: whether
  sudo will ask for the administrator's password, and that the interactive shape cannot run captured.
"""

import grp
import secrets
import subprocess

import pytest

from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.runner import CommandRunner
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import migrate
from pyoctopus.db.repositories import UserActivityRepository
from pyoctopus.services.accounts import AccountReader
from pyoctopus.services.audit import AuditService
from pyoctopus.services.group_admin import GroupAdmin

pytestmark = pytest.mark.vm


def exists(name):
    try:
        grp.getgrnam(name)
    except KeyError:
        return False
    return True


@pytest.fixture
def temp_group():
    name = f"pyotest-{secrets.token_hex(3)}"
    assert not exists(name)
    created = {"by_test": False}
    yield name, created
    if created["by_test"] and exists(name):
        subprocess.run(["sudo", "-n", "groupdel", "--", name], check=False)


@pytest.fixture
def groups(tmp_path):
    db = Database(tmp_path / "audit.db")
    migrate(db)
    runner = CommandRunner()
    yield GroupAdmin(runner, AuditService(db, actor="vm-test"), UserActivityRepository(db), AccountReader(runner),
                     sudo_available=lambda: True)
    db.close()


def test_create_and_delete_a_real_group(groups, temp_group):
    name, created = temp_group
    plan = groups.plan_create(name).plan
    assert plan is not None
    result = groups.execute(plan)
    created["by_test"] = result.ok or exists(name)
    assert result.ok and exists(name), result.message
    gid = grp.getgrnam(name).gr_gid
    assert 1000 <= gid <= 60000 and f"(GID {gid})" in result.message
    assert "already exists" in groups.plan_create(name).decision.reasons[0]
    delete = groups.plan_delete(name).plan
    assert delete is not None and delete.gid == gid
    assert groups.execute(delete).ok and not exists(name)
    assert [e["outcome"] for e in groups.audit.recent()] == ["success", "success"]


def test_real_system_groups_are_protected(groups):
    for name, reason in (("sudo", "protected"), ("adm", "protected"), ("root", "protected"),
                         ("systemd-journal", "protected")):
        assert reason in groups.plan_delete(name).decision.reasons[0]
    with pytest.raises(CommandNotAllowed):
        CommandRunner().run(["groupdel", "--", "sudo"], privileged=True)
    with pytest.raises(CommandNotAllowed):
        CommandRunner().run(["groupadd", "-g", "0", "--", "pyotest-x"], privileged=True)


def test_sudo_will_ask_for_the_administrators_password():
    # The VM guide's administrator has no NOPASSWD rule, so 'sudo -n -k -- true' must be refused.
    assert CommandRunner().sudo_requires_password() is True


def test_the_password_shape_never_runs_captured():
    with pytest.raises(CommandNotAllowed):
        CommandRunner().run(["passwd", "--", "nobody"], privileged=True)
