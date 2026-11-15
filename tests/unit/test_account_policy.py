"""ProtectionPolicy truth tables. Pure: built from parsed text, no files or commands."""

import pytest

from pyoctopus.services.account_policy import (
    AdminState,
    ProtectionPolicy,
    admin_candidates,
    viable_admins,
)
from pyoctopus.services.accounts import AccountSnapshot, PasswordStatus, UidRange, parse_group, parse_passwd

PASSWD = """\
root:x:0:0:root:/root:/bin/bash
sshd:x:110:65534::/run/sshd:/usr/sbin/nologin
admin1:x:1000:1000::/home/admin1:/bin/bash
admin2:x:1001:1001::/home/admin2:/bin/bash
carol:x:1002:1002::/home/carol:/bin/bash
dave:x:1003:27::/home/dave:/bin/bash
nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin
"""
GROUP = """\
root:x:0:
shadow:x:42:
adm:x:4:
sudo:x:27:admin1,admin2
admin:x:118:
admin1:x:1000:
admin2:x:1001:
carol:x:1002:
developers:x:1010:carol
docker:x:1011:
"""


def snapshot(passwd=PASSWD, group=GROUP, errors=()):
    return AccountSnapshot(tuple(parse_passwd(passwd)[0]), tuple(parse_group(group)[0]), UidRange(1000, 60000),
                           errors=errors)


def state(**passwords):
    """passwords: name -> P/L/NP; anything not given is P. Nobody is expired unless 'expired' is passed."""
    expired = passwords.pop("expired", ())
    names = ("root", "admin1", "admin2", "carol", "dave")
    return AdminState({n: PasswordStatus(passwords.get(n, "P")) for n in names},
                      {n: n in expired for n in names})


POLICY = ProtectionPolicy(frozenset({"admin1"}))     # admin1 is running PyOctopus
NOBODY_LOGGED_IN = frozenset()


def check(action, name, *, snap=None, group=None, admin=None, logged_in=NOBODY_LOGGED_IN, policy=POLICY):
    return policy.check(action, name, snap or snapshot(), group=group,
                        admin_state=state() if admin is None else admin, logged_in=logged_in)


# ---- protected accounts

@pytest.mark.parametrize("action", ["modify", "delete", "lock", "unlock", "disable", "enable", "sudo_grant"])
@pytest.mark.parametrize("name", ["root", "sshd", "nobody"])
def test_root_and_system_accounts_are_protected(action, name):
    decision = check(action, name)
    assert not decision.allowed
    assert "root account is protected" in decision.reasons[0] or "system account" in decision.reasons[0]


def test_unknown_user_is_refused():
    assert "not a local user" in check("lock", "ghost").reasons[0]


def test_incomplete_account_data_refuses_everything():
    snap = snapshot(errors=("Cannot read /etc/group: Permission denied",))
    for action in ("create", "lock", "delete"):
        decision = check(action, "carol", snap=snap)
        assert not decision.allowed and "incomplete" in decision.reasons[0]


def test_uid_range_comes_from_login_defs():
    snap = AccountSnapshot(snapshot().users, snapshot().groups, UidRange(1002, 60000))
    assert "system account" in check("modify", "admin2", snap=snap).reasons[0]
    assert check("modify", "carol", snap=snap).allowed


# ---- current session

@pytest.mark.parametrize("action", ["delete", "lock", "disable", "sudo_revoke"])
def test_current_session_is_protected(action):
    decision = check(action, "admin1")
    assert not decision.allowed and "running this PyOctopus session" in decision.reasons[0]


def test_current_session_can_still_be_modified_and_unlocked():
    assert check("modify", "admin1").allowed and check("unlock", "admin1").allowed


# ---- active sessions

@pytest.mark.parametrize("action", ["delete", "disable"])
def test_logged_in_user_cannot_be_deleted_or_disabled(action):
    decision = check(action, "carol", logged_in=frozenset({"carol"}))
    assert not decision.allowed and "active login sessions" in decision.reasons[0]
    unknown = check(action, "carol", logged_in=None)
    assert not unknown.allowed and "could not be determined" in unknown.reasons[0]


def test_locking_a_logged_in_user_is_allowed_with_warning():
    decision = check("lock", "carol", logged_in=frozenset({"carol"}))
    assert decision.allowed and "SSH key logins still work" in decision.warnings[0]


# ---- last viable administrator

def test_viable_admin_definition():
    snap = snapshot()
    assert admin_candidates(snap) == ("dave", "admin1", "admin2")       # dave: primary group sudo
    assert viable_admins(snap, state()) == ("dave", "admin1", "admin2")
    assert viable_admins(snap, state(dave="L", admin2="NP")) == ("admin1",)
    assert viable_admins(snap, state(expired=("dave", "admin2"))) == ("admin1",)
    assert viable_admins(snap, AdminState()) is None
    partial = AdminState({"admin1": PasswordStatus("P")}, {"admin1": False})
    assert viable_admins(snap, partial) is None                          # dave/admin2 unknown


@pytest.mark.parametrize("action", ["delete", "lock", "disable", "sudo_revoke"])
def test_last_viable_admin_cannot_be_removed(action):
    only_admin2 = state(admin1="L", dave="L")
    decision = check(action, "admin2", admin=only_admin2)
    assert not decision.allowed and "last known viable administrator" in decision.reasons[0]
    assert check(action, "admin2").allowed                              # others remain viable


def test_removing_a_non_viable_admin_is_allowed():
    assert check("delete", "admin2", admin=state(admin2="L", dave="L")).allowed


@pytest.mark.parametrize("action", ["delete", "lock", "disable", "sudo_revoke"])
def test_unknown_admin_state_refuses_admin_changes(action):
    decision = check(action, "admin2", admin=AdminState())
    assert not decision.allowed and "Cannot confirm" in decision.reasons[0]


def test_unknown_admin_state_does_not_block_non_admins():
    assert check("lock", "carol", admin=AdminState()).allowed


# ---- groups

def test_blocked_groups():
    for group in ("root", "shadow"):
        decision = check("group_add", "carol", group=group)
        assert not decision.allowed and "equivalent to root" in decision.reasons[0]


def test_admin_groups_go_through_sudo_actions():
    for group in ("sudo", "admin"):
        assert "sudo access actions" in check("group_add", "carol", group=group).reasons[0]
        assert "sudo access actions" in check("group_remove", "admin2", group=group).reasons[0]


def test_privileged_group_needs_a_warning():
    decision = check("group_add", "carol", group="docker")
    assert decision.allowed and "equivalent to root access" in decision.warnings[0]
    assert check("group_add", "carol", group="adm").warnings
    assert check("group_add", "admin2", group="developers").warnings == ()


def test_group_membership_rules():
    assert "already a member" in check("group_add", "carol", group="developers").reasons[0]
    assert "already a member" in check("group_add", "carol", group="carol").reasons[0]     # primary
    assert "primary group" in check("group_remove", "carol", group="carol").reasons[0]
    assert "not a supplementary member" in check("group_remove", "admin2", group="developers").reasons[0]
    assert "not a local group" in check("group_add", "carol", group="nope").reasons[0]
    assert "No group" in check("group_add", "carol").reasons[0]
    assert check("group_remove", "carol", group="developers").allowed


# ---- sudo

def test_sudo_grant_warns_and_never_claims_effective_privileges():
    decision = check("sudo_grant", "carol")
    assert decision.allowed
    assert any("does not verify the effective sudo privileges" in w for w in decision.warnings)
    assert "already a member" in check("sudo_grant", "admin2").reasons[0]


def test_sudo_revoke_rules():
    assert "not a member" in check("sudo_revoke", "carol").reasons[0]
    assert "primary group" in check("sudo_revoke", "dave").reasons[0]
    with_admin = snapshot(group=GROUP.replace("admin:x:118:", "admin:x:118:admin2"))
    decision = check("sudo_revoke", "admin2", snap=with_admin)
    assert decision.allowed and any("also in 'admin'" in w for w in decision.warnings)


def test_no_sudo_group():
    snap = snapshot(group="\n".join(line for line in GROUP.splitlines() if not line.startswith("sudo")))
    assert "no 'sudo' group" in check("sudo_grant", "carol", snap=snap).reasons[0]


# ---- create and warnings

def test_create():
    assert check("create", "erin").allowed
    assert "already exists" in check("create", "carol").reasons[0]
    assert "group named 'developers'" in check("create", "developers").reasons[0]


def test_lock_and_disable_are_described_differently():
    lock, disable = check("lock", "carol"), check("disable", "carol")
    assert "SSH key logins still work" in lock.warnings[0]
    assert "including SSH keys" in disable.warnings[0]


def test_disable_does_not_claim_to_lock_the_password():
    decision = check("disable", "carol")
    assert decision.allowed and "password lock is not changed" in decision.warnings[0]
    assert check("delete", "carol").allowed            # home notes come from the deletion plan (user_admin)


def test_unknown_action_is_a_programming_error():
    with pytest.raises(ValueError):
        check("format_disk", "carol")
