"""Safety rules for account changes (User & Access, Stage 4.1). Pure: no I/O, so every rule is testable.

Rules, applied to every change before confirmation and again just before it runs:

* Only human accounts (UID_MIN..UID_MAX from login.defs, not ``nobody``) can be changed; root and
  system accounts never.
* The current administrative session (the user running PyOctopus, and the user behind sudo)
  cannot be deleted, locked, disabled or lose sudo-group membership.
* The last known viable administrator cannot be removed (see below).
* When the state a rule depends on cannot be read, the change is refused, not guessed.
* Groups equivalent to root (root, shadow, disk, kmem) are never assigned; other privileged groups
  are allowed with a warning; the administrative groups are changed only through the sudo actions.

Limitation: sudo-group membership is not proof of sudo privileges.
A "viable administrator" here is a member of ``sudo`` or ``admin`` whose password is usable
(``passwd --status``: P) and whose account has not expired. That is what the default
Ubuntu/Debian sudoers rules (%sudo, %admin ALL=(ALL:ALL) ALL) grant, but PyOctopus does not read
/etc/sudoers. The real rights can differ: the %sudo rule may have been removed or restricted,
NOPASSWD rules make a password unnecessary, and files in /etc/sudoers.d can grant rights to users
outside these groups. The count is therefore "last *known* viable administrator", a safeguard
against the common lockout mistakes rather than a guarantee.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from pyoctopus.core.command_rules import BLOCKED_GROUPS
from pyoctopus.services.accounts import AccountSnapshot, LocalUser, PasswordStatus

ADMIN_GROUPS = ("sudo", "admin")       # groups granted sudo by the default Ubuntu/Debian sudoers
SUDO_GROUP = "sudo"                    # the group PyOctopus grants
# Allowed with a warning: each gives significant extra power.
PRIVILEGED_GROUPS = {
    "adm": "can read all system logs, which may include sensitive data",
    "systemd-journal": "can read the full system journal",
    "lxd": "can control containers, which is equivalent to root access",
    "incus-admin": "can control containers, which is equivalent to root access",
    "docker": "can control Docker, which is equivalent to root access",
    "libvirt": "can control virtual machines and their disks",
    "sys": "has access to some system files",
}

ACTIONS = ("create", "modify", "delete", "lock", "unlock", "disable", "enable",
           "group_add", "group_remove", "sudo_grant", "sudo_revoke", "ssh_key_add", "ssh_key_remove",
           "password_set")
# Actions after which the target can no longer act as an administrator.
REMOVES_ADMIN = frozenset({"delete", "lock", "disable", "sudo_revoke"})
# Actions refused for the current session's own account. Removing one of its SSH keys could cut off
# the administrator's own remote access, so that is refused too (adding a key is allowed).
SESSION_PROTECTED = frozenset({"delete", "lock", "disable", "sudo_revoke", "ssh_key_remove"})
# Actions refused while the target has active login sessions.
NEEDS_NO_SESSIONS = frozenset({"delete", "disable"})


@dataclass(frozen=True)
class AdminState:
    """What is known about each account for the viable-administrator rule. None = could not be read."""

    password: Mapping[str, PasswordStatus] | None = None
    expired: Mapping[str, bool] | None = None         # name -> account expired (or disabled)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reasons: tuple[str, ...] = ()       # why it is refused
    warnings: tuple[str, ...] = ()      # shown in the confirmation dialog when allowed

    @classmethod
    def refuse(cls, *reasons: str) -> Decision:
        return cls(False, tuple(reasons))


def admin_candidates(snapshot: AccountSnapshot) -> tuple[str, ...]:
    """Members (primary or supplementary) of the administrative groups."""
    names: dict[str, None] = {}
    for group in ADMIN_GROUPS:
        for name in snapshot.members_of(group):
            names[name] = None
    return tuple(names)


def viable_admins(snapshot: AccountSnapshot, state: AdminState) -> tuple[str, ...] | None:
    """Known viable administrators, or None when any candidate's state is unknown."""
    if state.password is None or state.expired is None:
        return None
    viable = []
    for name in admin_candidates(snapshot):
        status = state.password.get(name)
        expired = state.expired.get(name)
        if status is None or expired is None:
            return None
        if status.state == "P" and not expired:
            viable.append(name)
    return tuple(viable)


class ProtectionPolicy:
    def __init__(self, session_users: frozenset[str]) -> None:
        # The user running PyOctopus and, when started through sudo, the user behind it.
        self.session_users = session_users

    def check(self, action: str, name: str, snapshot: AccountSnapshot, *, group: str | None = None,
              admin_state: AdminState = AdminState(), logged_in: frozenset[str] | None = None) -> Decision:
        """Decide whether ``action`` on account ``name`` (and ``group``) may proceed.

        ``logged_in`` is the set of users with active sessions, or None if it could not be read.
        """
        if action not in ACTIONS:
            raise ValueError(f"Unknown account action '{action}'.")
        if not snapshot.complete:
            return Decision.refuse("Account information is incomplete: " + "; ".join(snapshot.errors))
        if action == "create":
            return self._create(name, snapshot)

        user = snapshot.user(name)
        if user is None:
            return Decision.refuse(f"'{name}' is not a local user account.")
        if refusal := self._protected_account(user, snapshot):
            return refusal
        if action in SESSION_PROTECTED and name in self.session_users:
            return Decision.refuse(f"'{name}' is the account running this PyOctopus session.")
        if action in NEEDS_NO_SESSIONS:
            if logged_in is None:
                return Decision.refuse("Active sessions could not be determined.")
            if name in logged_in:
                return Decision.refuse(f"'{name}' has active login sessions; ask them to log out first.")

        warnings: list[str] = []
        if action in ("group_add", "group_remove"):
            decision = self._group_change(action, user, group, snapshot)
            if not decision.allowed:
                return decision
            warnings += decision.warnings
        elif action in ("sudo_grant", "sudo_revoke"):
            decision = self._sudo_change(action, user, snapshot)
            if not decision.allowed:
                return decision
            warnings += decision.warnings
        elif action == "lock":
            warnings.append("Locking blocks password logins only: SSH key logins still work. "
                            "Use 'disable' to block every login.")
        elif action == "disable":
            warnings.append("Disabling expires the account, blocking all logins including SSH keys. The password "
                            "lock is not changed, and existing sessions are not ended.")
        elif action == "password_set":
            if name in self.session_users:
                warnings.append(f"'{name}' is your own account: the new password replaces yours, for sudo too.")
            if name in admin_candidates(snapshot):
                warnings.append(f"'{name}' is an administrator (sudo/admin group): the new password also "
                                "authorises sudo for them.")

        if action in REMOVES_ADMIN and name in admin_candidates(snapshot):
            if refusal := self._last_admin(name, snapshot, admin_state):
                return refusal
        return Decision(True, warnings=tuple(warnings))

    # ---- individual rules

    @staticmethod
    def _create(name: str, snapshot: AccountSnapshot) -> Decision:
        if snapshot.user(name):
            return Decision.refuse(f"A user named '{name}' already exists.")
        if snapshot.group(name):
            return Decision.refuse(f"A group named '{name}' already exists (useradd creates a group with "
                                   "the user's name).")
        return Decision(True)

    @staticmethod
    def _protected_account(user: LocalUser, snapshot: AccountSnapshot) -> Decision | None:
        if user.uid == 0 or user.name == "root":
            return Decision.refuse("The root account is protected.")
        if not snapshot.is_human(user):
            low, high = snapshot.uid_range.minimum, snapshot.uid_range.maximum
            return Decision.refuse(f"'{user.name}' (UID {user.uid}) is a system account; only accounts with "
                                   f"UIDs {low}-{high} can be changed.")
        return None

    @staticmethod
    def _group_change(action: str, user: LocalUser, group_name: str | None,
                      snapshot: AccountSnapshot) -> Decision:
        if not group_name:
            return Decision.refuse("No group was given.")
        group = snapshot.group(group_name)
        if group is None:
            return Decision.refuse(f"'{group_name}' is not a local group.")
        if group.name in BLOCKED_GROUPS:
            return Decision.refuse(f"Membership of '{group.name}' is equivalent to root access and is blocked.")
        if group.name in ADMIN_GROUPS:
            return Decision.refuse(f"'{group.name}' grants sudo access; use the sudo access actions instead.")
        is_primary = group.gid == user.gid
        is_member = user.name in group.members
        if action == "group_add":
            if is_primary or is_member:
                return Decision.refuse(f"'{user.name}' is already a member of '{group.name}'.")
            warning = PRIVILEGED_GROUPS.get(group.name)
            return Decision(True, warnings=(f"Members of '{group.name}' {warning}.",) if warning else ())
        if is_primary:
            return Decision.refuse(f"'{group.name}' is the primary group of '{user.name}' and cannot be removed.")
        if not is_member:
            return Decision.refuse(f"'{user.name}' is not a supplementary member of '{group.name}'.")
        return Decision(True)

    @staticmethod
    def _sudo_change(action: str, user: LocalUser, snapshot: AccountSnapshot) -> Decision:
        sudo = snapshot.group(SUDO_GROUP)
        if sudo is None:
            return Decision.refuse("There is no 'sudo' group on this system (is sudo installed?).")
        member = user.name in sudo.members or user.gid == sudo.gid
        note = ("Membership of 'sudo' grants administrator rights only through the sudoers rule "
                "'%sudo ALL=(ALL:ALL) ALL'; PyOctopus does not verify the effective sudo privileges.")
        if action == "sudo_grant":
            if member:
                return Decision.refuse(f"'{user.name}' is already a member of 'sudo'.")
            return Decision(True, warnings=(f"'{user.name}' will be able to run any command as root.", note))
        if not member:
            return Decision.refuse(f"'{user.name}' is not a member of 'sudo'.")
        if user.gid == sudo.gid:
            return Decision.refuse(f"'sudo' is the primary group of '{user.name}' and cannot be removed.")
        warnings = [note]
        if user.name in snapshot.members_of("admin"):
            warnings.append(f"'{user.name}' is also in 'admin', which grants sudo on Ubuntu; "
                            "that membership is not changed.")
        return Decision(True, warnings=tuple(warnings))

    @staticmethod
    def _last_admin(name: str, snapshot: AccountSnapshot, state: AdminState) -> Decision | None:
        viable = viable_admins(snapshot, state)
        if viable is None:
            return Decision.refuse("Cannot confirm another viable administrator would remain (password and "
                                   "expiry state needs sudo authentication).")
        if name in viable and len(viable) == 1:
            return Decision.refuse(f"'{name}' is the last known viable administrator; another administrator "
                                   "must exist first.")
        return None
