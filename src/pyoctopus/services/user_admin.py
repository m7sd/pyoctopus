"""Shared plan → confirm → execute path for account changes (User & Access, Stage 4.1).

The same pattern as process termination:

1. a service builds an ``AccountPlan``: the exact command, the policy warnings, and whether the
   administrator must type the account name to confirm (deletion);
2. the UI shows it in a confirmation dialog; a declined plan is recorded with ``record_cancelled``;
3. ``execute`` re-checks the protection policy itself, against account data read at that moment
   (the system may have changed while the dialog was open), then runs the command through the
   central runner. The command is derived from the plan's fields, never passed in separately.

Every attempt is written to audit_logs (module "users") and linked to a user_activity row. Only the
command line and names are recorded; PyOctopus never passes passwords or keys in argv, so none can
reach the audit trail.

Stage 4.3 adds the first operation, user creation (``plan_create``). The other operations' plan
builders arrive in later Stage 4 steps.

Creation checks, made when the plan is built and again inside ``execute``:

* the name follows the POSIX/Debian rule and is not a reserved system name;
* no user or group of that name exists, locally or in any NSS source (LDAP …): ``getpwnam`` /
  ``getgrnam`` are asked, not only /etc/passwd and /etc/group;
* the home directory useradd would create does not already exist (a leftover from a deleted
  account would otherwise be reused, with the new user not owning the old files);
* the shell is listed in /etc/shells, and the comment passes ``validate_gecos``;
* sudo is already authenticated: PyOctopus never prompts for a password here.

A failed or timed-out command is never retried. The account files are read again and the result
reports anything that was partly created; nothing is removed automatically.

Stage 4.4 adds the account-state changes and deletion:

* lock / unlock (``usermod --lock`` / ``--unlock``): the password only; SSH keys still work;
* disable / enable (``usermod --expiredate 1`` / ``''``): account expiry, which blocks every login
  including SSH keys; independent of the password lock;
* delete (``userdel -- USER``): the home directory and mail spool are kept by default. Removing
  them (``userdel --remove``) is a separate opt-in, allowed only for a home at the standard
  location (useradd's HOME/<user>) that no other account uses, and the UI asks for a second typed
  confirmation.

Each plan reads the account's current state first, so a change that would do nothing (locking a
locked password, enabling an account without an expiry date) is refused before confirmation.
After running, the state is read again and any difference from the expected result is reported.

Stage 4.5 adds group membership and sudo access:

* add to a group: ``usermod --append --groups GROUP -- USER`` (never without --append, which would
  replace every supplementary group); remove: ``gpasswd --delete USER GROUP``;
* sudo: ``usermod --append --groups sudo -- USER`` / ``gpasswd --delete USER sudo``. This changes
  membership of the sudo group only; the effective privileges come from /etc/sudoers, which
  PyOctopus does not read, so nothing here claims to prove or remove effective sudo rights;
* root, shadow, disk and kmem are never assigned; sudo/admin change only through the sudo action;
  revoking sudo from root, the session's account or the last known viable administrator is refused.

Stage 8.2 adds setting a password (``plan_password``): ``sudo -k -- passwd -- USER`` runs attached to
the real terminal while the TUI is suspended. ``-k`` makes sudo ignore cached credentials, so it asks
for the administrator's own password every time (proving who is at the keyboard) before passwd asks
for the new password twice. PyOctopus never sees, stores or logs either password. It is refused when
sudo would not ask (NOPASSWD rules, or running as root), because the identity could not be confirmed.

Stage 4.6 adds SSH public keys (services/ssh_keys.py, core/ssh_key_helper.py): the helper runs as
the target user, adds one validated public key or removes one by fingerprint, and keeps every other
line. Human accounts only; removing a key from the session's own account is refused (it could cut
off the administrator's remote access). The audit trail stores the fingerprint, type and comment.
"""

from __future__ import annotations

import grp
import os
import pwd
from collections.abc import Callable
from dataclasses import dataclass, replace

from pyoctopus.core.errors import CommandNotAllowed, ValidationError
from pyoctopus.core.results import ActionResult, Outcome
from pyoctopus.core.runner import Runner
from pyoctopus.db.repositories import UserActivityRepository
from pyoctopus.services.account_policy import (
    NEEDS_NO_SESSIONS,
    REMOVES_ADMIN,
    SUDO_GROUP,
    AdminState,
    Decision,
    ProtectionPolicy,
    admin_candidates,
)
from pyoctopus.core.validators import validate_gecos, validate_group_name, validate_username
from pyoctopus.services.accounts import AccountReader, AccountSnapshot
from pyoctopus.services.ssh_keys import (
    WEAK_RSA_BITS,
    KeyListing,
    KeyReader,
    display_command,
    helper_argv,
    parse_helper_result,
    parse_public_key,
)
from pyoctopus.services.audit import AuditService

AUDIT_ACTIONS = {
    "create": "user.create", "modify": "user.modify", "delete": "user.delete",
    "lock": "user.lock", "unlock": "user.unlock", "disable": "user.disable", "enable": "user.enable",
    "group_add": "user.group_add", "group_remove": "user.group_remove",
    "sudo_grant": "user.sudo_grant", "sudo_revoke": "user.sudo_revoke",
    "ssh_key_add": "user.ssh_key_add", "ssh_key_remove": "user.ssh_key_remove",
    "password_set": "user.password_set",
}
KEY_ACTIONS = ("ssh_key_add", "ssh_key_remove")


# Names useradd would accept but that belong to system accounts and groups on Debian/Ubuntu, or that
# would look like one. Refused for creation even when no such account exists on this host.
RESERVED_NAMES = frozenset({
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy",
    "www-data", "backup", "list", "irc", "gnats", "nobody", "nogroup", "_apt", "sshd", "syslog",
    "messagebus", "polkitd", "dnsmasq", "uuidd", "tss", "landscape", "pollinate", "fwupd-refresh",
    "usbmux", "avahi", "colord", "cups", "geoclue", "kernoops", "rtkit", "saned", "whoopsie", "lightdm",
    "gdm", "postfix", "mysql", "postgres", "ftp", "operator", "halt", "shutdown", "tty", "users", "staff",
    "admin", "sudo", "wheel", "adm", "shadow", "disk", "kmem", "lxd", "docker", "libvirt", "incus-admin",
    "ubuntu", "debian",
})
RESERVED_PREFIXES = ("systemd-", "_")
SUDO_REQUIRED = "Creating a user needs sudo authentication: press 'a' to authenticate, then try again."
SUDO_NEEDED = "This account change needs sudo authentication: press 'a' to authenticate, then try again."
STATE_ACTIONS = ("lock", "unlock", "disable", "enable")
MEMBERSHIP_ACTIONS = ("group_add", "group_remove", "sudo_grant", "sudo_revoke")
STATE_LABELS = {"lock": "Lock password", "unlock": "Unlock password", "disable": "Disable account",
                "enable": "Enable account"}
NO_PASSWORD_NOTE = ("No password is set yet: the account cannot log in with a password until one is set. "
                    "You can set one right after creating it, or later with 'p' on the Users tab.")
REAUTH_NOTE = ("To confirm it is you, sudo first asks for YOUR password (cached sudo credentials are ignored), "
               "then passwd asks for the new password twice. PyOctopus never sees either password.")
REAUTH_IMPOSSIBLE = ("sudo does not ask you for a password (a NOPASSWD rule, or PyOctopus runs as root), so "
                     "PyOctopus cannot confirm it is you. Set the password in a terminal with 'sudo passwd -- {user}'.")
REAUTH_UNKNOWN = ("Could not check whether sudo will ask for your password, so PyOctopus cannot confirm it is "
                  "you. Set the password in a terminal with 'sudo passwd -- {user}'.")


def nss_account_exists(name: str) -> bool:
    """True if any NSS source (files, LDAP, SSSD …) knows a user or group with this name."""
    for lookup in (pwd.getpwnam, grp.getgrnam):
        try:
            lookup(name)
            return True
        except KeyError:
            continue
    return False


def logged_in_users(monitor) -> frozenset[str] | None:
    """Users with active sessions according to the session reader, or None if it failed."""
    sessions = monitor.sessions()
    if sessions.error:
        return None
    return frozenset(s.user for s in sessions.sessions if s.user)


def membership_group(plan: "AccountPlan") -> str:
    return plan.activity_group or SUDO_GROUP


@dataclass(frozen=True)
class AccountState:
    """Password and expiry state from the sudo-only reads; ``error`` set when they could not be read."""

    password: str | None = None        # "P", "L", "NP" or "?"
    expires: object = None             # datetime.date, or None for "never"
    expired: bool | None = None
    error: str | None = None


def state_action_problem(action: str, state: AccountState) -> str | None:
    """Why ``action`` would do nothing (or cannot be judged) for an account in ``state``; None if it applies."""
    if state.error:
        return f"Current account state could not be read: {state.error}"
    if action == "lock" and state.password == "L":
        return "The password is already locked."
    if action == "unlock" and state.password != "L":
        return "The password is not locked."
    if action == "disable" and state.expired:
        return "The account is already disabled (expired)."
    if action == "enable" and state.expires is None:
        return "The account has no expiry date, so it is not disabled."
    return None


GROUP_TIMING_NOTE = ("Group changes apply from the user's next login; sessions that are already open keep "
                     "their current groups.")
SUDO_REVOKE_NOTE = ("Sessions that are already open may keep the sudo group until they log out. Rules in "
                    "/etc/sudoers.d, or membership of 'admin', can still grant sudo; PyOctopus does not read them.")


def group_choices(snapshot: AccountSnapshot, name: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(groups the user could be added to, groups they could be removed from), for the UI's lists.

    Excludes the blocked root-equivalent groups and the administrative groups (sudo access has its
    own action), the user's primary group, and groups they already belong to. The policy re-checks
    whatever is chosen.
    """
    from pyoctopus.core.command_rules import BLOCKED_GROUPS
    from pyoctopus.services.account_policy import ADMIN_GROUPS
    user = snapshot.user(name)
    if user is None:
        return (), ()
    excluded = BLOCKED_GROUPS | set(ADMIN_GROUPS)
    member = set(snapshot.supplementary_groups(name))
    addable = tuple(sorted(g.name for g in snapshot.groups
                           if g.name not in excluded and g.name not in member and g.gid != user.gid))
    removable = tuple(sorted(g for g in member if g not in excluded))
    return addable, removable


def deletion_notes(home: str, uid: int, remove_home: bool) -> tuple[str, ...]:
    if remove_home:
        return (f"The home directory {home} and the mail spool are permanently removed. This cannot be undone.",
                "Files the user owns elsewhere (outside the home) are not removed.")
    return (f"The home directory {home} and the mail spool are kept. Their owner UID {uid} may later be "
            "reused by a new account, which would then own these files.",)


@dataclass(frozen=True)
class PlanOutcome:
    plan: AccountPlan | None          # None when refused
    decision: Decision


_VALUE_ACTIONS = {"create", "modify"}          # the only actions that take a comment or shell
_GROUP_ACTIONS = {"group_add", "group_remove"}  # the only actions that take a group


@dataclass(frozen=True)
class AccountPlan:
    """One account change. The command is derived from these fields (see ``argv``), never supplied
    separately, so the account and group the policy checked are exactly the ones the command changes."""

    action: str                          # one of account_policy.ACTIONS
    username: str
    group: str | None = None             # group_add / group_remove only
    comment: str | None = None           # create (optional) / modify
    login_shell: str | None = None       # create (required) / modify
    remove_home: bool = False            # delete only: also remove the home and mail spool (opt-in)
    key_line: str | None = None          # ssh_key_add: the validated public key (sent on stdin)
    fingerprint: str | None = None       # ssh_key_add / ssh_key_remove: the key's SHA256 fingerprint
    expected_sha256: str | None = None   # ssh_key_*: authorized_keys content hash the administrator saw
    warnings: tuple[str, ...] = ()
    typed_confirmation: bool = False     # the administrator must type the account name (deletion)

    def __post_init__(self) -> None:
        if self.action not in AUDIT_ACTIONS:
            raise ValueError(f"Unknown account action '{self.action}'.")
        if (self.group is not None) != (self.action in _GROUP_ACTIONS):
            raise ValueError(f"A group is required for, and only for, {sorted(_GROUP_ACTIONS)}.")
        if self.action not in _VALUE_ACTIONS and (self.comment is not None or self.login_shell is not None):
            raise ValueError(f"'{self.action}' takes no comment or shell.")
        if self.action == "create" and self.login_shell is None:
            raise ValueError("'create' needs a login shell.")
        if self.action == "modify" and (self.comment is None) == (self.login_shell is None):
            raise ValueError("'modify' changes exactly one property: comment or shell.")
        if self.remove_home and self.action != "delete":
            raise ValueError("Only 'delete' can remove a home directory.")
        is_key = self.action in KEY_ACTIONS
        if not is_key and (self.key_line or self.fingerprint or self.expected_sha256):
            raise ValueError("Only SSH-key actions take a key, fingerprint or content hash.")
        if is_key and (self.fingerprint is None or self.expected_sha256 is None):
            raise ValueError("SSH-key actions need the key fingerprint and the content hash that was shown.")
        if (self.key_line is not None) != (self.action == "ssh_key_add"):
            raise ValueError("A public key is required for, and only for, 'ssh_key_add'.")

    @property
    def argv(self) -> tuple[str, ...]:
        """The exact command (without the sudo prefix); it must also satisfy core/command_rules.py."""
        user = ("--", self.username)
        match self.action:
            case "create":
                comment = ("--comment", self.comment) if self.comment is not None else ()
                return ("useradd", "--create-home", "--user-group", "--shell", self.login_shell, *comment, *user)
            case "modify":
                option = ("--comment", self.comment) if self.comment is not None else ("--shell", self.login_shell)
                return ("usermod", *option, *user)
            case "delete":
                return ("userdel", "--remove", *user) if self.remove_home else ("userdel", *user)
            case "lock":
                return ("usermod", "--lock", *user)
            case "unlock":
                return ("usermod", "--unlock", *user)
            case "disable":
                return ("usermod", "--expiredate", "1", *user)
            case "enable":
                return ("usermod", "--expiredate", "", *user)
            case "group_add":
                return ("usermod", "--append", "--groups", self.group, *user)
            case "group_remove":
                return ("gpasswd", "--delete", self.username, self.group)
            case "sudo_grant":
                return ("usermod", "--append", "--groups", SUDO_GROUP, *user)
            case "sudo_revoke":
                return ("gpasswd", "--delete", self.username, SUDO_GROUP)
            case "ssh_key_add":
                return helper_argv("add", self.expected_sha256)
            case "ssh_key_remove":
                return helper_argv("remove", self.fingerprint, self.expected_sha256)
            case "password_set":
                return ("passwd", "--", self.username)
        raise AssertionError(self.action)

    @property
    def run_as(self) -> str | None:
        """SSH-key changes run as the target user (the helper), everything else as root."""
        return self.username if self.action in KEY_ACTIONS else None

    @property
    def stdin(self) -> str | None:
        return self.key_line + "\n" if self.action == "ssh_key_add" else None

    @property
    def audit_command(self) -> list[str]:
        """What the audit trail records and the dialog shows: the helper's source is abbreviated."""
        if self.action in KEY_ACTIONS:
            return display_command(self.username, *self.argv[5:])
        if self.action == "password_set":
            return ["sudo", "-k", "--", *self.argv]          # -k: sudo asks for the administrator's password
        return ["sudo", "-n", "--", *self.argv]

    @property
    def activity_group(self) -> str | None:
        """The group a membership change affects (sudo for the sudo actions), for audit and user_activity."""
        if self.action in ("sudo_grant", "sudo_revoke"):
            return SUDO_GROUP
        return self.group

    @property
    def audit_action(self) -> str:
        return AUDIT_ACTIONS[self.action]

    @property
    def target(self) -> str:
        return f"{self.username} ({self.group})" if self.group else self.username


class AccountAdmin:
    """Runs plans. The protection policy is always re-evaluated here, against account data read at
    that moment, so no caller can skip it or supply its own (possibly stale or permissive) check."""

    def __init__(self, runner: Runner, audit: AuditService, activity: UserActivityRepository,
                 reader: AccountReader, policy: ProtectionPolicy, *,
                 sudo_available: Callable[[], bool], logged_in: Callable[[], frozenset[str] | None],
                 nss_exists: Callable[[str], bool] = nss_account_exists,
                 path_exists: Callable[[str], bool] = os.path.lexists) -> None:
        self.runner = runner
        self.audit = audit
        self.activity = activity
        self.reader = reader
        self.policy = policy
        self.sudo_available = sudo_available
        self.logged_in = logged_in      # users with active sessions, or None if they cannot be read
        self.nss_exists = nss_exists
        self.path_exists = path_exists
        self.keys = KeyReader(runner)

    def current_decision(self, plan: AccountPlan) -> Decision:
        """The policy decision for ``plan`` using freshly read state (also used to build plans)."""
        snapshot = self.reader.snapshot()
        admin_state = AdminState()
        if plan.action in REMOVES_ADMIN and plan.username in admin_candidates(snapshot):
            admin_state = self._admin_state(snapshot)
        logged_in = self.logged_in() if plan.action in NEEDS_NO_SESSIONS else None
        decision = self.policy.check(plan.action, plan.username, snapshot, group=plan.group,
                                     admin_state=admin_state, logged_in=logged_in)
        if plan.action == "create":
            problems = self._creation_problems(plan, snapshot)
            if problems:
                return Decision(False, tuple(problems) + decision.reasons)
        if plan.remove_home and decision.allowed:
            problems = self._home_removal_problems(plan, snapshot)
            if problems:
                return Decision(False, tuple(problems))
        return decision

    @staticmethod
    def _home_removal_problems(plan: AccountPlan, snapshot: AccountSnapshot) -> list[str]:
        user = snapshot.user(plan.username)
        expected = f"{snapshot.home_base}/{plan.username}"
        if user is None:
            return []
        if user.home != expected:
            return [f"The home directory {user.home} is not at the standard location {expected}; PyOctopus "
                    "removes only standard home directories. Delete the account and keep the home instead."]
        shared = [u.name for u in snapshot.users if u.name != user.name
                  and (u.home == user.home or u.home.startswith(user.home + "/"))]
        if shared:
            return [f"{user.home} is also the home of {', '.join(shared)}; it cannot be removed."]
        return []

    def account_state(self, name: str) -> AccountState:
        sudo = self.sudo_available()
        passwords = self.reader.password_states(sudo)
        if passwords.error:
            return AccountState(error=passwords.error)
        status = passwords.values.get(name)
        if status is None:
            return AccountState(error=f"'{name}' is not listed by 'passwd --status'.")
        expiry = self.reader.expiry(name, sudo)
        if expiry.error:
            return AccountState(password=status.state, error=expiry.error)
        return AccountState(status.state, expiry.values["expires"], expiry.values["expired"])

    def plan_state_change(self, username: str, action: str) -> PlanOutcome:
        """Lock, unlock, disable or enable: checked against the current state and the policy."""
        if action not in STATE_ACTIONS:
            raise ValueError(f"Not an account-state action: '{action}'.")
        if not self.sudo_available():
            return PlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        try:
            name = validate_username(username)
        except ValidationError as exc:
            return PlanOutcome(None, Decision.refuse(str(exc)))
        plan = AccountPlan(action, name)
        decision = self.current_decision(plan)
        if not decision.allowed:
            return PlanOutcome(None, decision)
        if problem := state_action_problem(action, self.account_state(name)):
            return PlanOutcome(None, Decision.refuse(problem))
        extra = {"unlock": ("Password logins work again (if a password is set).",),
                 "enable": ("Clears the expiry date. The password lock is not changed.",)}.get(action, ())
        return PlanOutcome(replace(plan, warnings=decision.warnings + extra), decision)

    def plan_password(self, username: str) -> PlanOutcome:
        """Set a password interactively (Stage 8.2); refused unless sudo will really ask who you are."""
        if not self.sudo_available():
            return PlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        try:
            name = validate_username(username)
        except ValidationError as exc:
            return PlanOutcome(None, Decision.refuse(str(exc)))
        plan = AccountPlan("password_set", name)
        decision = self.current_decision(plan)
        if not decision.allowed:
            return PlanOutcome(None, decision)
        if refusal := self._reauth_problem(name):
            return PlanOutcome(None, Decision.refuse(refusal))
        state = self.account_state(name)
        if state.password is None:
            return PlanOutcome(None, Decision.refuse(f"The password state of '{name}' could not be read: "
                                                     f"{state.error}"))
        notes = {"L": f"The password of '{name}' is locked: setting a new one also unlocks it.",
                 "NP": f"'{name}' has no password yet."}
        extra = [notes[state.password]] if state.password in notes else []
        if state.expired:
            extra.append(f"The account '{name}' is disabled (expired): it still cannot log in until it is enabled.")
        return PlanOutcome(replace(plan, warnings=(*decision.warnings, *extra, REAUTH_NOTE)), decision)

    def _reauth_problem(self, name: str) -> str | None:
        required = self.runner.sudo_requires_password()
        if required is True:
            return None
        return (REAUTH_IMPOSSIBLE if required is False else REAUTH_UNKNOWN).format(user=name)

    def verify_password(self, plan: AccountPlan) -> dict:
        state = self.reader.password_states(self.sudo_available())
        status = state.values.get(plan.username) if state.error is None else None
        return {"password": status.state if status else None, "error": state.error}

    @staticmethod
    def _password_report(plan: AccountPlan, found: dict, result) -> str | None:
        if result.ok:
            if found["error"]:
                return f"The result could not be verified: {found['error']}"
            if found["password"] != "P":
                return (f"passwd succeeded, but verification found the password state is "
                        f"{found['password'] or 'unknown'}, not usable (P).")
            return None
        if result.outcome is Outcome.CANCELLED:
            return "Interrupted at the prompt. Nothing was retried."
        if result.outcome is Outcome.TIMEOUT:
            return "Nobody answered the prompts in time. Nothing was retried."
        return ("sudo or passwd did not succeed (a wrong sudo password, new passwords that did not match, or one "
                "the password policy rejected). Nothing was retried.")

    def plan_delete(self, username: str, remove_home: bool = False) -> PlanOutcome:
        """Delete an account; the home is kept unless ``remove_home`` (a separately confirmed opt-in)."""
        if not self.sudo_available():
            return PlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        try:
            name = validate_username(username)
        except ValidationError as exc:
            return PlanOutcome(None, Decision.refuse(str(exc)))
        plan = AccountPlan("delete", name, remove_home=remove_home, typed_confirmation=True)
        decision = self.current_decision(plan)
        if not decision.allowed:
            return PlanOutcome(None, decision)
        user = self.reader.snapshot().user(name)
        notes = deletion_notes(user.home, user.uid, remove_home) if user else ()
        return PlanOutcome(replace(plan, warnings=decision.warnings + notes), decision)

    def plan_group_change(self, username: str, action: str, group: str) -> PlanOutcome:
        """Add the user to, or remove them from, one supplementary group (not sudo/admin: see plan_sudo_change)."""
        if action not in ("group_add", "group_remove"):
            raise ValueError(f"Not a group action: '{action}'.")
        if not self.sudo_available():
            return PlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        try:
            name, group = validate_username(username), validate_group_name(group)
        except ValidationError as exc:
            return PlanOutcome(None, Decision.refuse(str(exc)))
        plan = AccountPlan(action, name, group=group)
        decision = self.current_decision(plan)
        if not decision.allowed:
            return PlanOutcome(None, decision)
        return PlanOutcome(replace(plan, warnings=decision.warnings + (GROUP_TIMING_NOTE,)), decision)

    def plan_sudo_change(self, username: str, action: str) -> PlanOutcome:
        """Grant (add to 'sudo') or revoke (remove from 'sudo')."""
        if action not in ("sudo_grant", "sudo_revoke"):
            raise ValueError(f"Not a sudo action: '{action}'.")
        if not self.sudo_available():
            return PlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        try:
            name = validate_username(username)
        except ValidationError as exc:
            return PlanOutcome(None, Decision.refuse(str(exc)))
        plan = AccountPlan(action, name)
        decision = self.current_decision(plan)
        if not decision.allowed:
            return PlanOutcome(None, decision)
        extra: tuple[str, ...] = (SUDO_REVOKE_NOTE,) if action == "sudo_revoke" else (GROUP_TIMING_NOTE,)
        if action == "sudo_grant":
            state = self.account_state(name)
            if state.error is None and state.password != "P":
                extra += (f"'{name}' has no usable password, so sudo cannot ask them to authenticate until an "
                          "administrator sets one with 'sudo passwd'.",)
        return PlanOutcome(replace(plan, warnings=decision.warnings + extra), decision)

    # ---- SSH public keys (Stage 4.6)

    def list_keys(self, username: str) -> KeyListing:
        """The user's authorized keys, read by the helper running as that user (needs sudo)."""
        if not self.sudo_available():
            return KeyListing(error=SUDO_NEEDED)
        try:
            name = validate_username(username)
        except ValidationError as exc:
            return KeyListing(error=str(exc))
        snapshot = self.reader.snapshot()
        user = snapshot.user(name)
        if user is None or not snapshot.is_human(user) or user.uid == 0:
            return KeyListing(error=f"SSH keys can be managed here only for human accounts, not '{name}'.")
        return self.keys.listing(name)

    def plan_key_add(self, username: str, key_text: str) -> PlanOutcome:
        if not self.sudo_available():
            return PlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        try:
            name = validate_username(username)
            key = parse_public_key(key_text)
        except ValidationError as exc:
            return PlanOutcome(None, Decision.refuse(str(exc)))
        listing = self.list_keys(name)
        if listing.error:
            return PlanOutcome(None, Decision.refuse(f"The authorized keys could not be read: {listing.error}"))
        if listing.by_fingerprint(key.fingerprint):
            return PlanOutcome(None, Decision.refuse(f"This key ({key.fingerprint}) is already authorized for '{name}'."))
        plan = AccountPlan("ssh_key_add", name, key_line=key.line, fingerprint=key.fingerprint,
                           expected_sha256=listing.sha256)
        decision = self.current_decision(plan)
        if not decision.allowed:
            return PlanOutcome(None, decision)
        warnings = [f"Adds one line to {listing.path}; the other lines are kept unchanged."]
        if not listing.dir_exists:
            warnings.append("~/.ssh does not exist yet: it is created with mode 0700, owned by the user.")
        warnings.append("authorized_keys is written with mode 0600, owned by the user.")
        if key.bits is not None and key.bits < WEAK_RSA_BITS:
            warnings.append(f"This RSA key has {key.bits} bits; {WEAK_RSA_BITS} or more (or Ed25519) is recommended.")
        return PlanOutcome(replace(plan, warnings=decision.warnings + tuple(warnings) + listing.notes), decision)

    def plan_key_remove(self, username: str, fingerprint: str) -> PlanOutcome:
        if not self.sudo_available():
            return PlanOutcome(None, Decision.refuse(SUDO_NEEDED))
        try:
            name = validate_username(username)
        except ValidationError as exc:
            return PlanOutcome(None, Decision.refuse(str(exc)))
        listing = self.list_keys(name)
        if listing.error:
            return PlanOutcome(None, Decision.refuse(f"The authorized keys could not be read: {listing.error}"))
        key = listing.by_fingerprint(fingerprint)
        if key is None:
            return PlanOutcome(None, Decision.refuse(f"The key {fingerprint} is not in {listing.path}."))
        plan = AccountPlan("ssh_key_remove", name, fingerprint=fingerprint, expected_sha256=listing.sha256)
        decision = self.current_decision(plan)
        if not decision.allowed:
            return PlanOutcome(None, decision)
        warnings = [f"Removes line {key.line} ({key.type}, {key.comment or 'no comment'}) from {listing.path}; "
                    "the other lines are kept unchanged.",
                    "Whoever holds this key can no longer log in with it; sessions already open are not ended."]
        if key.options:
            warnings.append("This line has key options (such as command= or from=); they are removed with it.")
        return PlanOutcome(replace(plan, warnings=decision.warnings + tuple(warnings) + listing.notes), decision)

    def verify_keys(self, plan: AccountPlan) -> dict:
        listing = self.keys.listing(plan.username)
        if listing.error:
            return {"error": listing.error}
        return {"present": listing.by_fingerprint(plan.fingerprint) is not None, "file_mode": listing.file_mode,
                "dir_mode": listing.dir_mode, "owner_ok": listing.file_uid in (None, listing.uid),
                "error": None}

    @staticmethod
    def _key_report(plan: AccountPlan, found: dict, ok: bool) -> str | None:
        if found["error"]:
            return f"The result could not be verified: {found['error']}"
        wanted = plan.action == "ssh_key_add"
        if not ok:
            changed = found["present"] == wanted
            return ("The key list nevertheless changed. Nothing was retried." if changed
                    else "authorized_keys is unchanged. Nothing was retried.")
        problems = []
        if found["present"] != wanted:
            problems.append("the key is " + ("missing" if wanted else "still present"))
        if found["file_mode"] not in (None, "0600"):
            problems.append(f"authorized_keys has mode {found['file_mode']}")
        if found["dir_mode"] not in (None, "0700"):
            problems.append(f"~/.ssh has mode {found['dir_mode']}")
        if not found["owner_ok"]:
            problems.append("authorized_keys is not owned by the user")
        return f"The change was made, but verification found: {'; '.join(problems)}." if problems else None

    def home_removal_allowed(self, username: str) -> str | None:
        """None if the home of ``username`` may be removed, otherwise why not (for the dialog's option)."""
        snapshot = self.reader.snapshot()
        problems = self._home_removal_problems(AccountPlan("delete", username, remove_home=True), snapshot)
        return problems[0] if problems else None

    def _creation_problems(self, plan: AccountPlan, snapshot: AccountSnapshot) -> list[str]:
        name = plan.username
        problems = []
        if name in RESERVED_NAMES or name.startswith(RESERVED_PREFIXES):
            problems.append(f"'{name}' is reserved for system accounts.")
        if not snapshot.user(name) and not snapshot.group(name) and self.nss_exists(name):
            problems.append(f"'{name}' already exists in the system account database (an NSS source such as LDAP).")
        home = f"{snapshot.home_base}/{name}"
        if self.path_exists(home):
            problems.append(f"{home} already exists (perhaps left by a deleted account); useradd would reuse it.")
        if not snapshot.shells:
            problems.append("No login shells could be read from /etc/shells.")
        elif plan.login_shell not in snapshot.shells:
            problems.append(f"'{plan.login_shell}' is not a login shell listed in /etc/shells.")
        return problems

    def plan_create(self, username: str, login_shell: str, comment: str = "") -> PlanOutcome:
        """Validate the form values and build a creation plan, or explain why it is refused."""
        if not self.sudo_available():
            return PlanOutcome(None, Decision.refuse(SUDO_REQUIRED))
        try:
            name = validate_username(username)
            comment = validate_gecos(comment)
        except ValidationError as exc:
            return PlanOutcome(None, Decision.refuse(str(exc)))
        plan = AccountPlan("create", name, login_shell=login_shell, comment=comment or None)
        decision = self.current_decision(plan)
        if not decision.allowed:
            return PlanOutcome(None, decision)
        return PlanOutcome(replace(plan, warnings=decision.warnings + (NO_PASSWORD_NOTE,)), decision)

    def verify_create(self, plan: AccountPlan) -> dict:
        """What exists now for ``plan.username`` (read after useradd ran, successfully or not)."""
        after = self.reader.snapshot()
        user = after.user(plan.username)
        primary = after.primary_group(user) if user else None
        home = user.home if user else f"{after.home_base}/{plan.username}"
        return {"user_entry": user is not None, "group_entry": after.group(plan.username) is not None,
                "home": home, "home_exists": self.path_exists(home), "shell": user.shell if user else None,
                "primary_group": primary.name if primary else None}

    def verify_delete(self, plan: AccountPlan, home: str | None) -> dict:
        after = self.reader.snapshot()
        return {"user_entry": after.user(plan.username) is not None, "home": home,
                "home_exists": self.path_exists(home) if home else None}

    @staticmethod
    def _deletion_report(plan: AccountPlan, found: dict, ok: bool) -> str | None:
        home, exists = found["home"], found["home_exists"]
        if ok:
            problems = []
            if found["user_entry"]:
                problems.append("the user entry is still present")
            if plan.remove_home and exists:
                problems.append(f"{home} still exists")
            if not plan.remove_home and exists is False:
                problems.append(f"{home} no longer exists")
            return f"userdel succeeded, but verification found: {'; '.join(problems)}." if problems else None
        state = "the account still exists" if found["user_entry"] else "the account was removed anyway"
        home_state = "" if home is None else f"; {home} {'still exists' if exists else 'is gone'}"
        return f"After the failure, {state}{home_state}. Nothing was retried; check it before trying again."

    def verify_membership(self, plan: AccountPlan) -> dict:
        group = membership_group(plan)
        after = self.reader.snapshot()
        return {"group": group, "member": group in after.supplementary_groups(plan.username)}

    @staticmethod
    def _membership_report(plan: AccountPlan, found: dict, ok: bool) -> str | None:
        wanted = plan.action in ("group_add", "sudo_grant")
        reached = found["member"] == wanted
        where = f"'{found['group']}'"
        if ok and not reached:
            state = "is not" if wanted else "is still"
            return f"The command succeeded, but verification found '{plan.username}' {state} a member of {where}."
        if not ok and reached:
            return f"The membership of {where} nevertheless changed. Nothing was retried."
        return None if ok else f"The membership of {where} is unchanged. Nothing was retried."

    def verify_state(self, plan: AccountPlan) -> dict:
        state = self.account_state(plan.username)
        return {"password": state.password, "expired": state.expired,
                "expires": state.expires.isoformat() if state.expires else None, "error": state.error}

    @staticmethod
    def _state_report(plan: AccountPlan, found: dict, ok: bool) -> str | None:
        if found["error"]:
            return f"The result could not be verified: {found['error']}"
        reached = {"lock": found["password"] == "L", "unlock": found["password"] not in ("L", None),
                   "disable": bool(found["expired"]), "enable": found["expires"] is None}[plan.action]
        done = {"lock": "locked", "unlock": "unlocked", "disable": "disabled", "enable": "enabled"}[plan.action]
        if ok and not reached:
            return f"usermod succeeded, but verification found the account is not {done} as expected."
        if not ok and reached:
            return f"The account nevertheless appears {done} now. Nothing was retried."
        return None if ok else "The account state is unchanged. Nothing was retried."

    @staticmethod
    def _creation_report(plan: AccountPlan, found: dict, ok: bool) -> str | None:
        if ok:
            problems = []
            if not found["user_entry"]:
                problems.append("no user entry")
            if found["primary_group"] != plan.username:
                problems.append(f"primary group is {found['primary_group']!r}")
            if found["shell"] not in (None, plan.login_shell):
                problems.append(f"shell is {found['shell']}")
            if not found["home_exists"]:
                problems.append(f"{found['home']} was not created")
            return f"useradd succeeded, but verification found: {'; '.join(problems)}." if problems else None
        present = [label for label, key in (("user entry", "user_entry"), (f"group '{plan.username}'", "group_entry"),
                                            (f"home {found['home']}", "home_exists")) if found[key]]
        if not present:
            return "Nothing was created."
        return (f"The account may be partly created (found: {', '.join(present)}). Nothing was retried or "
                "removed; check it before trying again.")

    def _admin_state(self, snapshot) -> AdminState:
        sudo = self.sudo_available()
        passwords = self.reader.password_states(sudo)
        if passwords.error:
            return AdminState()
        expired = {}
        for name in admin_candidates(snapshot):
            expiry = self.reader.expiry(name, sudo)
            if expiry.error:
                return AdminState(passwords.values, None)
            expired[name] = expiry.values["expired"]
        return AdminState(passwords.values, expired)

    def record_cancelled(self, plan: AccountPlan) -> int:
        audit_id = self.audit.record_cancelled(module="users", action=plan.audit_action, target=plan.target,
                                               command=self._recorded_command(plan), privileged=True,
                                               details=self._key_details(plan) if plan.action in KEY_ACTIONS else None)
        self.activity.add(audit_id=audit_id, username=plan.username, operation=plan.action,
                          group_name=plan.activity_group)
        return audit_id

    @staticmethod
    def _recorded_command(plan: AccountPlan) -> list[str] | tuple[str, ...]:
        return plan.audit_command if plan.action in (*KEY_ACTIONS, "password_set") else plan.argv

    @staticmethod
    def _key_details(plan: AccountPlan) -> dict:
        key = plan.key_line.split(None, 2) if plan.key_line else []
        return {"fingerprint": plan.fingerprint, "key_type": key[0] if key else None,
                "comment": key[2] if len(key) > 2 else None}

    def execute(self, plan: AccountPlan) -> ActionResult:
        details = {"group": plan.activity_group} if plan.activity_group else None
        if plan.action in KEY_ACTIONS:
            details = self._key_details(plan)
        with self.audit.record(module="users", action=plan.audit_action, target=plan.target,
                               command=self._recorded_command(plan), privileged=True, details=details) as entry:
            self.activity.add(audit_id=entry.id, username=plan.username, operation=plan.action,
                              group_name=plan.activity_group)
            decision = self.current_decision(plan)
            if not decision.allowed:
                reason = "; ".join(decision.reasons)
                entry.finish_outcome(Outcome.DENIED, f"Refused by the protection policy: {reason}")
                return ActionResult(False, f"Not done: {reason}", Outcome.DENIED, audit_id=entry.id)
            before = self.reader.snapshot().user(plan.username) if plan.action == "delete" else None
            home_before = before.home if before else None
            if not self.sudo_available():
                entry.finish_outcome(Outcome.DENIED, "sudo is not authenticated; nothing was run.")
                return ActionResult(False, "Not done: sudo is not authenticated (press 'a').", Outcome.DENIED,
                                    audit_id=entry.id)
            if plan.action == "password_set" and (refusal := self._reauth_problem(plan.username)):
                entry.finish_outcome(Outcome.DENIED, refusal)
                return ActionResult(False, f"Not done: {refusal}", Outcome.DENIED, audit_id=entry.id)
            try:
                if plan.action == "password_set":
                    # Attached to the terminal (the caller suspended the TUI); nothing is captured.
                    result = self.runner.run_reauthenticated(list(plan.argv))        # never retried
                else:
                    result = self.runner.run(list(plan.argv), privileged=True, as_user=plan.run_as,
                                             input_text=plan.stdin)                   # never retried
            except CommandNotAllowed as exc:
                entry.finish_outcome(Outcome.ERROR, str(exc))
                return ActionResult(False, f"Not done: {exc}", Outcome.ERROR, audit_id=entry.id)
            output = (result.stderr or result.stdout).strip().splitlines()
            detail = output[0] if output else f"exit code {result.returncode}"
            if plan.action in KEY_ACTIONS and not result.ok:
                detail = parse_helper_result(result).error or detail
            report, found = None, None
            if plan.action == "create":
                found = self.verify_create(plan)
                report = self._creation_report(plan, found, result.ok)
            elif plan.action == "delete":
                found = self.verify_delete(plan, home_before)
                report = self._deletion_report(plan, found, result.ok)
            elif plan.action in STATE_ACTIONS:
                found = self.verify_state(plan)
                report = self._state_report(plan, found, result.ok)
            elif plan.action in MEMBERSHIP_ACTIONS:
                found = self.verify_membership(plan)
                report = self._membership_report(plan, found, result.ok)
            elif plan.action in KEY_ACTIONS:
                found = self.verify_keys(plan)
                report = self._key_report(plan, found, result.ok)
            elif plan.action == "password_set":
                found = self.verify_password(plan)
                report = self._password_report(plan, found, result)
            message = None if result.ok and report is None else " ".join(
                part for part in ((None if result.ok else detail), report) if part)
            details = {"verification": found} if found else {}
            if plan.action == "delete":
                details["remove_home"] = plan.remove_home
            if plan.action in KEY_ACTIONS:
                details.update(self._key_details(plan))
            entry.finish(result, message=message, details=details or None,
                         command=plan.audit_command if plan.action in (*KEY_ACTIONS, "password_set") else None)
        if result.ok:
            text = f"{plan.audit_action} {plan.target}: done."
            return ActionResult(True, f"{text} {report}" if report else text, Outcome.SUCCESS,
                                audit_id=entry.id, details={"verification": found} if found else {})
        text = f"{plan.audit_action} {plan.target} failed: {detail}"
        return ActionResult(False, f"{text} {report}" if report else text, result.outcome, audit_id=entry.id,
                            details={"verification": found} if found else {})
