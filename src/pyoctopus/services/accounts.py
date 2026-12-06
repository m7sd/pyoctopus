"""Read-only information about local accounts (User & Access, Stage 4.1).

Unprivileged sources, read directly (all world-readable, and local-only: an LDAP/NSS user is not
in these files and is therefore never offered for management):

* /etc/passwd and /etc/group: users, groups, UIDs/GIDs, homes, shells, memberships;
* /etc/login.defs: UID_MIN / UID_MAX, which separate human from system accounts on Debian/Ubuntu;
* /etc/shells: valid login shells;
* /etc/default/useradd: HOME, the directory under which ``useradd --create-home`` creates homes.

Privileged sources, read only when sudo is already authenticated (never prompting):

* ``passwd --status --all``: password state per account (P usable, L locked, NP none). This output
  contains no password hashes; /etc/shadow is never read directly and ``getent shadow`` is never used.
* ``chage --list -- USER``: account expiry date.

Malformed lines are skipped and counted; unreadable files are reported, never treated as empty.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.results import Outcome
from pyoctopus.core.runner import Runner

PASSWD = Path("/etc/passwd")
GROUP = Path("/etc/group")
LOGIN_DEFS = Path("/etc/login.defs")
SHELLS = Path("/etc/shells")
USERADD_DEFAULTS = Path("/etc/default/useradd")
DEFAULT_HOME_BASE = "/home"

DEFAULT_UID_MIN = 1000      # Debian/Ubuntu defaults when login.defs is missing or malformed
DEFAULT_UID_MAX = 60000
NOBODY = "nobody"
NOLOGIN_SHELLS = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")


@dataclass(frozen=True)
class LocalUser:
    name: str
    uid: int
    gid: int
    comment: str
    home: str
    shell: str


@dataclass(frozen=True)
class LocalGroup:
    name: str
    gid: int
    members: tuple[str, ...]          # supplementary members listed in /etc/group


@dataclass(frozen=True)
class UidRange:
    minimum: int = DEFAULT_UID_MIN
    maximum: int = DEFAULT_UID_MAX


@dataclass(frozen=True)
class AccountSnapshot:
    users: tuple[LocalUser, ...] = ()
    groups: tuple[LocalGroup, ...] = ()
    uid_range: UidRange = UidRange()
    shells: tuple[str, ...] = ()
    home_base: str = DEFAULT_HOME_BASE    # useradd's HOME
    errors: tuple[str, ...] = ()      # a source could not be read: data is incomplete
    notes: tuple[str, ...] = ()       # skipped malformed lines, defaults used, …
    gid_range: UidRange = UidRange()  # GID_MIN..GID_MAX: groups outside it are system groups (Stage 8.2)

    def is_user_group(self, group: LocalGroup) -> bool:
        """A regular group by Debian/Ubuntu convention: GID_MIN <= gid <= GID_MAX (not nogroup)."""
        return self.gid_range.minimum <= group.gid <= self.gid_range.maximum

    @property
    def complete(self) -> bool:
        return not self.errors

    def user(self, name: str) -> LocalUser | None:
        return next((u for u in self.users if u.name == name), None)

    def group(self, name: str) -> LocalGroup | None:
        return next((g for g in self.groups if g.name == name), None)

    def group_by_gid(self, gid: int) -> LocalGroup | None:
        return next((g for g in self.groups if g.gid == gid), None)

    def primary_group(self, user: LocalUser) -> LocalGroup | None:
        return self.group_by_gid(user.gid)

    def supplementary_groups(self, name: str) -> tuple[str, ...]:
        return tuple(g.name for g in self.groups if name in g.members)

    def groups_of(self, name: str) -> tuple[str, ...]:
        """Primary group first, then supplementary groups."""
        user = self.user(name)
        primary = self.primary_group(user) if user else None
        names = [primary.name] if primary else []
        names += [g for g in self.supplementary_groups(name) if g not in names]
        return tuple(names)

    def members_of(self, group_name: str) -> tuple[str, ...]:
        """Supplementary members plus users whose primary group this is."""
        group = self.group(group_name)
        if group is None:
            return ()
        primary = [u.name for u in self.users if u.gid == group.gid]
        return tuple(dict.fromkeys([*primary, *group.members]))

    def is_human(self, user: LocalUser) -> bool:
        """A regular login account by Debian/Ubuntu convention: UID_MIN <= uid <= UID_MAX, not nobody."""
        return self.uid_range.minimum <= user.uid <= self.uid_range.maximum and user.name != NOBODY


@dataclass(frozen=True)
class PasswordStatus:
    state: str                        # "P" usable, "L" locked, "NP" no password, "?" unrecognised


@dataclass(frozen=True)
class PrivilegedRead:
    """Result of a sudo-only read: values, or the reason they are unavailable."""

    values: dict = field(default_factory=dict)
    error: str | None = None


# --------------------------------------------------------------------------- pure parsers

def _lines(text: str) -> Iterable[tuple[int, str]]:
    for number, line in enumerate(text.splitlines(), 1):
        line = line.rstrip("\n")
        if line.strip() and not line.lstrip().startswith("#"):
            yield number, line


def parse_passwd(text: str) -> tuple[list[LocalUser], int]:
    """Return (users, skipped). NIS '+'/'-' entries, bad fields and duplicate names are skipped."""
    users, seen, skipped = [], set(), 0
    for _, line in _lines(text):
        fields = line.split(":")
        if len(fields) != 7 or not fields[0] or fields[0][0] in "+-" or fields[0] in seen:
            skipped += 1
            continue
        name, _pw, uid, gid, comment, home, shell = fields
        if not (uid.isascii() and uid.isdigit() and gid.isascii() and gid.isdigit()):
            skipped += 1
            continue
        seen.add(name)
        users.append(LocalUser(name, int(uid), int(gid), comment, home, shell))
    return users, skipped


def parse_group(text: str) -> tuple[list[LocalGroup], int]:
    groups, seen, skipped = [], set(), 0
    for _, line in _lines(text):
        fields = line.split(":")
        if len(fields) != 4 or not fields[0] or fields[0][0] in "+-" or fields[0] in seen:
            skipped += 1
            continue
        name, _pw, gid, members = fields
        if not (gid.isascii() and gid.isdigit()):
            skipped += 1
            continue
        seen.add(name)
        groups.append(LocalGroup(name, int(gid), tuple(m for m in members.split(",") if m)))
    return groups, skipped


def parse_login_defs(text: str) -> tuple[UidRange, list[str]]:
    values: dict[str, int] = {}
    notes = []
    for _, line in _lines(text):
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("UID_MIN", "UID_MAX"):
            if parts[1].isascii() and parts[1].isdigit():
                values[parts[0]] = int(parts[1])
            else:
                notes.append(f"Ignored invalid {parts[0]} in login.defs.")
    uid_range = UidRange(values.get("UID_MIN", DEFAULT_UID_MIN), values.get("UID_MAX", DEFAULT_UID_MAX))
    if uid_range.minimum > uid_range.maximum or uid_range.minimum < 1:
        notes.append("Inconsistent UID_MIN/UID_MAX in login.defs; using the Debian defaults.")
        uid_range = UidRange()
    return uid_range, notes


def parse_gid_range(text: str) -> UidRange:
    """GID_MIN / GID_MAX from login.defs; the Debian defaults when missing, invalid or inconsistent."""
    values: dict[str, int] = {}
    for _, line in _lines(text):
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("GID_MIN", "GID_MAX") and parts[1].isascii() and parts[1].isdigit():
            values[parts[0]] = int(parts[1])
    gid_range = UidRange(values.get("GID_MIN", DEFAULT_UID_MIN), values.get("GID_MAX", DEFAULT_UID_MAX))
    return gid_range if 1 <= gid_range.minimum <= gid_range.maximum else UidRange()


def parse_shells(text: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(line.strip() for _, line in _lines(text) if line.strip().startswith("/")))


def parse_useradd_home(text: str) -> str:
    """HOME= from /etc/default/useradd, or /home when unset or not a plain absolute path."""
    home = DEFAULT_HOME_BASE
    for _, line in _lines(text):
        key, sep, value = line.partition("=")
        if sep and key.strip() == "HOME":
            value = value.strip().strip('"').strip("'").rstrip("/")
            if value.startswith("/") and ".." not in value.split("/") and value.isprintable() and " " not in value:
                home = value
    return home


def parse_passwd_status(text: str) -> dict[str, PasswordStatus]:
    """Parse ``passwd --status --all``: 'NAME STATE DATE MIN MAX WARN INACTIVE' per line."""
    result = {}
    for _, line in _lines(text):
        fields = line.split()
        if len(fields) >= 2:
            state = fields[1] if fields[1] in ("P", "L", "NP") else "?"
            result[fields[0]] = PasswordStatus(state)
    return result


def parse_chage_expiry(text: str) -> dt.date | None | str:
    """Return the expiry date, None for 'never', or "?" when the line is missing or unparseable."""
    for _, line in _lines(text):
        key, sep, value = line.partition(":")
        if sep and key.strip() == "Account expires":
            value = value.strip()
            if value == "never":
                return None
            try:
                return dt.datetime.strptime(value, "%b %d, %Y").date()
            except ValueError:
                return "?"
    return "?"


# --------------------------------------------------------------------------- reader

@dataclass(frozen=True)
class SudoRules:
    """A user's effective sudo rules as sudo itself reports them ('sudo -l -U USER')."""

    allowed: bool                    # False: "User X is not allowed to run sudo on HOST"
    rules: tuple[str, ...] = ()      # e.g. "(ALL : ALL) ALL", "(root) NOPASSWD: /usr/bin/systemctl"


_SUDO_MAY_RUN = re.compile(r"^User (\S+) may run the following commands on ")
_SUDO_NOT_ALLOWED = re.compile(r"^User (\S+) is not allowed to run sudo on ")


def parse_sudo_list(text: str, user: str) -> SudoRules | None:
    """The rules in the output of 'sudo -l -U USER' (classic sudo and sudo-rs word it the same way).
    Defaults sections are left out; None if the output does not have the expected shape."""
    rules: list[str] = []
    in_rules = False
    found = False
    for line in text.splitlines():
        stripped = line.strip()
        if match := _SUDO_NOT_ALLOWED.match(stripped.removeprefix("sudo: ")):
            return SudoRules(False) if match.group(1) == user else None
        if match := _SUDO_MAY_RUN.match(stripped):
            if match.group(1) != user:
                return None
            in_rules = found = True
            continue
        if in_rules:
            if line[:1] in (" ", "\t") and stripped:
                rules.append(stripped)
            elif stripped:
                in_rules = False            # the next section (sudo prints none today, but be strict)
    if not found:
        return None
    return SudoRules(True, tuple(rules))


class AccountReader:
    def __init__(self, runner: Runner, *, passwd_path: Path = PASSWD, group_path: Path = GROUP,
                 login_defs_path: Path = LOGIN_DEFS, shells_path: Path = SHELLS,
                 useradd_defaults_path: Path = USERADD_DEFAULTS, today: Callable[[], dt.date] = dt.date.today) -> None:
        self.runner = runner
        self.passwd_path = passwd_path
        self.group_path = group_path
        self.login_defs_path = login_defs_path
        self.shells_path = shells_path
        self.useradd_defaults_path = useradd_defaults_path
        self._today = today

    def snapshot(self) -> AccountSnapshot:
        errors: list[str] = []
        notes: list[str] = []

        def read(path: Path, required: bool) -> str | None:
            try:
                return path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                message = f"Cannot read {path}: {exc.strerror or exc}"
                (errors if required else notes).append(message)
                return None

        users, groups, shells = [], [], ()
        uid_range = gid_range = UidRange()
        if (text := read(self.passwd_path, True)) is not None:
            users, skipped = parse_passwd(text)
            if skipped:
                notes.append(f"Skipped {skipped} malformed or duplicate line(s) in {self.passwd_path}.")
        if (text := read(self.group_path, True)) is not None:
            groups, skipped = parse_group(text)
            if skipped:
                notes.append(f"Skipped {skipped} malformed or duplicate line(s) in {self.group_path}.")
        if (text := read(self.login_defs_path, False)) is not None:
            uid_range, defs_notes = parse_login_defs(text)
            gid_range = parse_gid_range(text)
            notes += defs_notes
        else:
            notes.append(f"Using the default human UID range {DEFAULT_UID_MIN}-{DEFAULT_UID_MAX}.")
        if (text := read(self.shells_path, False)) is not None:
            shells = parse_shells(text)
        home_base = DEFAULT_HOME_BASE
        if self.useradd_defaults_path.exists() and (text := read(self.useradd_defaults_path, False)) is not None:
            home_base = parse_useradd_home(text)
        return AccountSnapshot(tuple(users), tuple(groups), uid_range, shells, home_base, tuple(errors),
                               tuple(notes), gid_range)

    # ---- sudo-only reads (never prompt; unavailable without cached credentials)

    def password_states(self, sudo_available: bool) -> PrivilegedRead:
        if not sudo_available:
            return PrivilegedRead(error="Password state needs sudo authentication (press 'a').")
        result = self.runner.run(["passwd", "--status", "--all"], privileged=True, timeout=10)
        if not result.ok:
            return PrivilegedRead(error=_failure("passwd --status --all", result))
        states = parse_passwd_status(result.stdout)
        if not states:
            return PrivilegedRead(error="Unexpected output from 'passwd --status --all'.")
        return PrivilegedRead(states)

    def sudo_rules(self, name: str, sudo_available: bool) -> PrivilegedRead:
        """values = {"rules": SudoRules}: what sudo itself says NAME may run ('sudo -n -l -U NAME').
        Read-only; needs cached sudo credentials (it is never prompted for)."""
        if not sudo_available:
            return PrivilegedRead(error="needs sudo (press 'a')")
        command = f"sudo -l -U {name}"
        try:
            result = self.runner.list_sudo_rules(name)
        except CommandNotAllowed as exc:
            return PrivilegedRead(error=f"'{command}' is not allowed: {exc}")
        output = f"{result.stdout}\n{result.stderr}"
        rules = parse_sudo_list(output, name)
        if rules is not None and (result.ok or not rules.allowed):
            return PrivilegedRead({"rules": rules})
        if not result.ok:
            if result.outcome is Outcome.DENIED:
                return PrivilegedRead(error="sudo credentials expired: press 'a', then open the details again.")
            return PrivilegedRead(error=_failure(command, result))
        return PrivilegedRead(error=f"Unexpected output from '{command}'.")

    def expiry(self, name: str, sudo_available: bool) -> PrivilegedRead:
        """values = {"expires": date | None, "expired": bool}"""
        if not sudo_available:
            return PrivilegedRead(error="Account expiry needs sudo authentication (press 'a').")
        result = self.runner.run(["chage", "--list", "--", name], privileged=True, timeout=10)
        if not result.ok:
            return PrivilegedRead(error=_failure(f"chage --list -- {name}", result))
        expires = parse_chage_expiry(result.stdout)
        if expires == "?":
            return PrivilegedRead(error=f"Unexpected output from 'chage --list' for {name}.")
        return PrivilegedRead({"expires": expires, "expired": expires is not None and expires <= self._today()})


def _failure(command: str, result) -> str:
    if result.outcome is Outcome.DENIED:
        return f"sudo refused '{command}' (authentication expired or not permitted)."
    if result.outcome is Outcome.TIMEOUT:
        return f"'{command}' timed out."
    message = (result.stderr or result.stdout).strip()
    return f"'{command}' failed: {message.splitlines()[0] if message else f'exit code {result.returncode}'}"
