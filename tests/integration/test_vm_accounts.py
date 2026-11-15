"""User & Access checks against the real system. Run ONLY on the isolated evaluation VM, after 'sudo -v'.

Stage 4.1 tests are read-only: they confirm the real output of the read-only commands matches the
parsers. The Stage 4.3–4.6 tests create temporary accounts named pyotest-<6 random characters>; the
cleanup removes such an account (with its home and any ~/.ssh) only if the test itself created it.
"""

import getpass
import grp
import os
import pwd
import re
import secrets
import subprocess

import pytest

from pyoctopus.core.privilege import invoking_user
from pyoctopus.core.runner import CommandRunner
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import migrate
from pyoctopus.db.repositories import UserActivityRepository
from pyoctopus.services.account_policy import ProtectionPolicy, admin_candidates
from pyoctopus.services.accounts import AccountReader
from pyoctopus.services.audit import AuditService
from pyoctopus.services.user_admin import AccountAdmin

pytestmark = pytest.mark.vm


@pytest.fixture
def reader():
    return AccountReader(CommandRunner())


def test_snapshot_matches_the_password_database(reader):
    snap = reader.snapshot()
    assert snap.complete
    me = snap.user(getpass.getuser())
    assert me is not None and me.uid == pwd.getpwnam(me.name).pw_uid
    assert snap.is_human(me) and not snap.is_human(snap.user("root"))
    assert snap.uid_range.minimum == 1000                       # Ubuntu default /etc/login.defs


def test_password_state_and_expiry_are_readable_with_sudo(reader):
    states = reader.password_states(sudo_available=True)
    assert states.error is None
    assert states.values[getpass.getuser()].state == "P"        # the tester logs in with a password
    assert states.values["root"].state in ("L", "P", "NP")
    expiry = reader.expiry(getpass.getuser(), sudo_available=True)
    assert expiry.error is None and expiry.values["expired"] is False


def test_policy_protects_the_tester(reader):
    snap = reader.snapshot()
    me = invoking_user()
    assert me in admin_candidates(snap)                          # member of sudo (VM guide step 0)
    decision = ProtectionPolicy(frozenset({me})).check("lock", me, snap)
    assert not decision.allowed


# ---- Stage 4.3: real creation of a temporary account (VM only)

TEST_ACCOUNT = re.compile(r"pyotest-[a-z0-9]{6}")


@pytest.fixture
def temporary_account():
    """A fresh pyotest-xxxxxx name. Cleanup removes it only if this test created it (recorded UID >= 1000)."""
    name = "pyotest-" + "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(6))
    assert TEST_ACCOUNT.fullmatch(name)
    with pytest.raises(KeyError):
        pwd.getpwnam(name)
    created = {}
    yield name, created
    if created.get("uid", 0) >= 1000 and TEST_ACCOUNT.fullmatch(name):
        # Test-only cleanup of the account this test made, including the home it created.
        subprocess.run(["sudo", "-n", "userdel", "--remove", "--", name], check=False, timeout=30)


def test_create_user_end_to_end(tmp_path, temporary_account):
    name, created = temporary_account
    runner = CommandRunner()
    db = Database(tmp_path / "audit.db")
    migrate(db)
    audit = AuditService(db, actor=getpass.getuser())
    admin = AccountAdmin(runner, audit, UserActivityRepository(db), AccountReader(runner),
                         ProtectionPolicy(frozenset({invoking_user()})), sudo_available=lambda: True,
                         logged_in=lambda: frozenset())
    outcome = admin.plan_create(name, "/bin/bash", "PyOctopus VM test")
    assert outcome.plan is not None, outcome.decision.reasons
    result = admin.execute(outcome.plan)
    try:
        created["uid"] = pwd.getpwnam(name).pw_uid          # recorded even after a partial failure
    except KeyError:
        pass
    assert result.ok, result.message
    entry = pwd.getpwnam(name)
    assert entry.pw_shell == "/bin/bash" and entry.pw_dir == f"/home/{name}" and entry.pw_gecos == "PyOctopus VM test"
    assert entry.pw_uid >= 1000
    assert grp.getgrgid(entry.pw_gid).gr_name == name
    st = os.stat(f"/home/{name}")
    assert st.st_uid == entry.pw_uid
    status = subprocess.run(["sudo", "-n", "passwd", "--status", name], capture_output=True, text=True).stdout
    assert status.split()[1] == "L"                                  # no password set
    assert audit.recent(1)[0]["outcome"] == "success"
    # A second attempt with the same name is refused before anything runs.
    assert admin.plan_create(name, "/bin/bash").plan is None
    db.close()


# ---- Stage 4.4: lock / unlock / disable / enable and deletion on a temporary account (VM only)

def admin_for(tmp_path):
    runner = CommandRunner()
    db = Database(tmp_path / "audit.db")
    migrate(db)
    audit = AuditService(db, actor=getpass.getuser())
    return AccountAdmin(runner, audit, UserActivityRepository(db), AccountReader(runner),
                        ProtectionPolicy(frozenset({invoking_user()})), sudo_available=lambda: True,
                        logged_in=lambda: frozenset()), audit


def make_test_account(admin, name, created):
    outcome = admin.plan_create(name, "/bin/bash")
    assert outcome.plan is not None, outcome.decision.reasons
    assert admin.execute(outcome.plan).ok
    created["uid"] = pwd.getpwnam(name).pw_uid


def expiry_line(name):
    out = subprocess.run(["sudo", "-n", "chage", "--list", "--", name], capture_output=True, text=True,
                         check=True, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).stdout
    return next(line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("Account expires"))


def test_lock_unlock_disable_enable_end_to_end(tmp_path, temporary_account):
    name, created = temporary_account
    admin, audit = admin_for(tmp_path)
    make_test_account(admin, name, created)
    # useradd sets the placeholder password '!', which passwd -S reports as L (locked).
    assert admin.account_state(name).password == "L"
    assert "already locked" in admin.plan_state_change(name, "lock").decision.reasons[0]
    # Unlocking a password-less ('!') account: on Ubuntu 24.04+ usermod exits 0 but leaves it locked.
    # PyOctopus's post-run verification catches that and says so; nothing is retried.
    result = admin.execute(admin.plan_state_change(name, "unlock").plan)
    assert result.ok and "not unlocked as expected" in result.message
    assert admin.account_state(name).password == "L"
    # Disable / enable use the expiry date only.
    assert admin.execute(admin.plan_state_change(name, "disable").plan).ok
    assert expiry_line(name) == "Jan 02, 1970" and admin.account_state(name).expired is True
    assert admin.account_state(name).password == "L"                 # the password lock was not touched
    assert admin.execute(admin.plan_state_change(name, "enable").plan).ok
    assert expiry_line(name) == "never"
    assert [e["action"] for e in audit.recent(4)] == ["user.enable", "user.disable", "user.unlock", "user.create"]


def set_test_password(name):
    """Test-only: give the temporary account a random password (via stdin; never printed or stored)."""
    assert TEST_ACCOUNT.fullmatch(name)
    secret = secrets.token_urlsafe(24)
    subprocess.run(["sudo", "-n", "chpasswd"], input=f"{name}:{secret}\n", text=True, check=True, timeout=30)


def test_lock_unlock_round_trip_with_a_password(tmp_path, temporary_account):
    name, created = temporary_account
    admin, audit = admin_for(tmp_path)
    make_test_account(admin, name, created)
    set_test_password(name)
    assert admin.account_state(name).password == "P"
    result = admin.execute(admin.plan_state_change(name, "lock").plan)
    assert result.ok and result.message == f"user.lock {name}: done."
    assert admin.account_state(name).password == "L"
    result = admin.execute(admin.plan_state_change(name, "unlock").plan)
    assert result.ok and result.message == f"user.unlock {name}: done."
    assert admin.account_state(name).password == "P"


def test_delete_keeps_home_end_to_end(tmp_path, temporary_account):
    name, created = temporary_account
    admin, audit = admin_for(tmp_path)
    make_test_account(admin, name, created)
    result = admin.execute(admin.plan_delete(name).plan)
    assert result.ok, result.message
    with pytest.raises(KeyError):
        pwd.getpwnam(name)
    assert os.path.isdir(f"/home/{name}")                            # kept
    # Test-only cleanup of the kept home (the fixture's userdel cannot, the account is gone).
    assert TEST_ACCOUNT.fullmatch(name) and created.get("uid", 0) >= 1000
    subprocess.run(["sudo", "-n", "rm", "-r", "--one-file-system", "--", f"/home/{name}"], check=True, timeout=30)
    created.clear()


def test_delete_with_home_removal_end_to_end(tmp_path, temporary_account):
    name, created = temporary_account
    admin, audit = admin_for(tmp_path)
    make_test_account(admin, name, created)
    assert admin.home_removal_allowed(name) is None
    result = admin.execute(admin.plan_delete(name, remove_home=True).plan)
    assert result.ok, result.message
    assert not os.path.exists(f"/home/{name}")
    assert '"remove_home": true' in audit.recent(1)[0]["details"]
    created.clear()


# ---- Stage 4.5: group membership and sudo on a temporary account (VM only)

def supplementary(name):
    return {g.gr_name for g in grp.getgrall() if name in g.gr_mem}


def test_group_add_remove_end_to_end(tmp_path, temporary_account):
    """Uses the standard 'users' group (GID 100 on Ubuntu); the temporary account is removed afterwards."""
    name, created = temporary_account
    admin, audit = admin_for(tmp_path)
    make_test_account(admin, name, created)
    assert admin.execute(admin.plan_group_change(name, "group_add", "users").plan).ok
    assert "users" in supplementary(name)
    # A second group is appended, the first is kept (--append).
    assert admin.execute(admin.plan_group_change(name, "group_add", "plugdev").plan).ok
    assert {"users", "plugdev"} <= supplementary(name)
    assert admin.execute(admin.plan_group_change(name, "group_remove", "users").plan).ok
    assert "users" not in supplementary(name) and "plugdev" in supplementary(name)
    assert admin.plan_group_change(name, "group_add", "shadow").plan is None
    assert [e["action"] for e in audit.recent(3)] == ["user.group_remove", "user.group_add", "user.group_add"]


def test_sudo_grant_revoke_end_to_end(tmp_path, temporary_account):
    """The temporary account has no usable password and no SSH key, so the brief membership cannot be used."""
    name, created = temporary_account
    admin, audit = admin_for(tmp_path)
    make_test_account(admin, name, created)
    grant = admin.plan_sudo_change(name, "sudo_grant").plan
    assert any("no usable password" in w for w in grant.warnings)
    assert admin.execute(grant).ok and "sudo" in supplementary(name)
    assert admin.execute(admin.plan_sudo_change(name, "sudo_revoke").plan).ok
    assert "sudo" not in supplementary(name)
    me = invoking_user()
    assert "running this PyOctopus session" in admin.plan_sudo_change(me, "sudo_revoke").decision.reasons[0]


# ---- Stage 4.6: SSH public keys on a temporary account (VM only; the real helper via sudo -u)

# A public key generated for these tests (the private half was discarded).
VM_TEST_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhWXvnzfYwPgF2Djsl+vrzV/Hm6JcAzKxRoPlDrhcbP "
               "pyoctopus-test")
VM_TEST_FP = "SHA256:ivYpBwZL9DHc90CyENCxhwoUpX4RJS156WDMP+Sbw6U"


def root_stat(path):
    out = subprocess.run(["sudo", "-n", "stat", "-c", "%a %u %g %F", "--", path], capture_output=True, text=True,
                         check=True).stdout.split(maxsplit=3)
    return out[0], int(out[1]), int(out[2]), out[3].strip()


def root_read(path):
    return subprocess.run(["sudo", "-n", "cat", "--", path], capture_output=True, text=True, check=True).stdout


def test_ssh_key_add_and_remove_end_to_end(tmp_path, temporary_account):
    name, created = temporary_account
    admin, audit = admin_for(tmp_path)
    make_test_account(admin, name, created)
    entry = pwd.getpwnam(name)
    listing = admin.list_keys(name)
    assert listing.error is None and listing.keys == () and not listing.dir_exists
    result = admin.execute(admin.plan_key_add(name, VM_TEST_KEY).plan)
    assert result.ok, result.message
    ssh_dir, keys = f"/home/{name}/.ssh", f"/home/{name}/.ssh/authorized_keys"
    assert root_stat(ssh_dir) == ("700", entry.pw_uid, entry.pw_gid, "directory")
    assert root_stat(keys) == ("600", entry.pw_uid, entry.pw_gid, "regular file")
    assert root_read(keys) == VM_TEST_KEY + "\n"
    assert [k.fingerprint for k in admin.list_keys(name).keys] == [VM_TEST_FP]     # matches ssh-keygen -l
    assert admin.plan_key_add(name, VM_TEST_KEY).plan is None                     # duplicate refused
    result = admin.execute(admin.plan_key_remove(name, VM_TEST_FP).plan)
    assert result.ok, result.message
    assert root_read(keys) == "" and root_stat(keys)[0] == "600"
    assert [e["action"] for e in audit.recent(2)] == ["user.ssh_key_remove", "user.ssh_key_add"]
    assert "authorized_keys helper" in audit.recent(1)[0]["command"]


def test_ssh_directory_symlink_trap_is_refused(tmp_path, temporary_account):
    """A ~/.ssh symlink to a root-owned directory must not be followed (the helper runs as the user)."""
    name, created = temporary_account
    admin, audit = admin_for(tmp_path)
    make_test_account(admin, name, created)
    assert TEST_ACCOUNT.fullmatch(name)
    subprocess.run(["sudo", "-n", "ln", "-s", "--", "/etc", f"/home/{name}/.ssh"], check=True, timeout=10)
    listing = admin.list_keys(name)
    assert listing.error and "symlink" in listing.error
    outcome = admin.plan_key_add(name, VM_TEST_KEY)
    assert outcome.plan is None and "symlink" in outcome.decision.reasons[0]
    assert not os.path.exists("/etc/authorized_keys")
