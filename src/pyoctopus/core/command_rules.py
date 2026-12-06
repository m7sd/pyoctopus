"""Argument rules for the account-management commands (User & Access, Stage 4).

The runner's allowlist is per executable, which is not enough for these tools: one extra flag
changes their meaning completely. ``userdel --remove`` deletes the home directory, and ``usermod -G``
without ``-a`` replaces every supplementary group. So each of these commands may only be run in
the exact shapes listed here; anything else raises CommandNotAllowed before a process starts.

Each shape ends with ``--`` before the account name where the tool accepts it, so a name can
never be read as an option. Names are re-validated here even though services validate them
first (defence in depth). The dangerous groups and the root account are refused here as well,
whatever the calling code decided.

Only the read-only shapes of ``passwd`` and ``chage`` are allowed: password setting is outside
PyOctopus. No general-purpose file command (cat, tee, mv, chmod …) is allowed.

Stage 4.6 adds two:

* ``python3`` only as ``python3 -I -S -c <the exact source of core/ssh_key_helper.py> OP …``. Any
  other code is refused, and the runner allows python3 only as a target user (``sudo -u``), never
  as root;
* ``sshd`` only as the read-only ``sshd -T -C user=USER,host=localhost,addr=127.0.0.1``, which
  reports the effective AuthorizedKeysFile for that user.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from pyoctopus.core import ssh_key_helper
from pyoctopus.core.errors import CommandNotAllowed, ValidationError
from pyoctopus.core.validators import (
    validate_block_address,
    validate_firewall_action,
    validate_firewall_source,
    validate_gecos,
    validate_group_name,
    validate_port,
    validate_protocol,
    validate_rule_number,
    validate_service_unit,
    validate_username,
)

# Membership of these groups is equivalent to root (raw disks, kernel memory, password hashes).
BLOCKED_GROUPS = frozenset({"root", "shadow", "disk", "kmem"})
_SHELL_PATH = re.compile(r"/[A-Za-z0-9._/-]{1,255}")

Rule = Callable[[Sequence[str]], None]


def _refuse(command: str, args: Sequence[str]) -> CommandNotAllowed:
    return CommandNotAllowed(f"'{command}' is not allowed with these arguments: {list(args)!r}.")


def _user(value: str) -> None:
    try:
        name = validate_username(value)
    except ValidationError as exc:
        raise CommandNotAllowed(str(exc)) from None
    if name != value or name == "root":
        raise CommandNotAllowed(f"Account '{value}' cannot be changed by PyOctopus.")


def _group(value: str) -> None:
    try:
        name = validate_group_name(value)
    except ValidationError as exc:
        raise CommandNotAllowed(str(exc)) from None
    if name != value or name in BLOCKED_GROUPS:
        raise CommandNotAllowed(f"Group '{value}' cannot be assigned by PyOctopus.")


def _shell(value: str) -> None:
    if not _SHELL_PATH.fullmatch(value) or "/../" in value + "/" or "//" in value:
        raise CommandNotAllowed(f"Invalid login shell path '{value}'.")


def _comment(value: str) -> None:
    try:
        if validate_gecos(value) != value:
            raise ValidationError("Comment has leading or trailing spaces.")
    except ValidationError as exc:
        raise CommandNotAllowed(str(exc)) from None


def _ends_with_user(command: str, args: Sequence[str], prefix_len: int) -> None:
    if len(args) != prefix_len + 2 or args[prefix_len] != "--":
        raise _refuse(command, args)
    _user(args[-1])


def useradd(args: Sequence[str]) -> None:
    """useradd --create-home --user-group --shell SHELL [--comment TEXT] -- USER"""
    head = ["--create-home", "--user-group", "--shell"]
    if list(args[:3]) != head or len(args) < 6:
        raise _refuse("useradd", args)
    _shell(args[3])
    rest = list(args[4:])
    if rest[0] == "--comment":
        if len(rest) < 2:
            raise _refuse("useradd", args)
        _comment(rest[1])
        rest = rest[2:]
    if len(rest) != 2 or rest[0] != "--":
        raise _refuse("useradd", args)
    _user(rest[1])


# Each shape: the fixed leading options, and the checker for the one value that follows them (None: no value).
# The shape is then completed by "-- USER".
_USERMOD_SHAPES: tuple[tuple[tuple[str, ...], Callable[[str], None] | None], ...] = (
    (("--comment",), _comment),
    (("--shell",), _shell),
    (("--lock",), None),                          # password lock only; SSH keys still work
    (("--unlock",), None),
    (("--expiredate", "1"), None),                # disable: expire the account (blocks every login, SSH keys too)
    (("--expiredate", ""), None),                 # enable: clear the expiry date (password lock unchanged)
    (("--append", "--groups"), _group),           # one supplementary group, never replacing the others
)


def usermod(args: Sequence[str]) -> None:
    for options, check in _USERMOD_SHAPES:
        n = len(options)
        if tuple(args[:n]) != options:
            continue
        if check is None:
            if len(args) == n + 2:
                _ends_with_user("usermod", args, n)
                return
            continue
        if len(args) == n + 3:
            check(args[n])
            _ends_with_user("usermod", args, n + 1)
            return
    raise _refuse("usermod", args)


def userdel(args: Sequence[str]) -> None:
    """userdel -- USER, or userdel --remove -- USER (never -f / --force, never the short -r).

    Deletion keeps the home directory by default. ``--remove`` (home and mail spool) is the
    separately approved opt-in of Stage 4.4; the service allows it only for a home at the standard
    location that no other account uses, after a second typed confirmation.
    """
    if args and args[0] == "--remove":
        _ends_with_user("userdel", args, 1)
    else:
        _ends_with_user("userdel", args, 0)


def gpasswd(args: Sequence[str]) -> None:
    """gpasswd --delete USER GROUP"""
    if len(args) != 3 or args[0] != "--delete":
        raise _refuse("gpasswd", args)
    _user(args[1])
    _group(args[2])


def passwd(args: Sequence[str]) -> None:
    """passwd --status --all  (read-only: lock state without password hashes). Setting a password is
    only possible through INTERACTIVE_RULES, never through a normal (captured, non-interactive) run."""
    if list(args) != ["--status", "--all"]:
        raise _refuse("passwd", args)


def passwd_interactive(args: Sequence[str]) -> None:
    """passwd -- USER, run attached to the real terminal behind 'sudo -k' (Stage 8.2): sudo asks for
    the administrator's own password first, then passwd asks for the new one. PyOctopus never sees either."""
    _ends_with_user("passwd", args, 0)


# Group names PyOctopus never creates or deletes, whatever the GID: the administrative and
# root-equivalent groups and the usual system groups (the service also refuses system GIDs).
PROTECTED_GROUP_NAMES = BLOCKED_GROUPS | frozenset({
    "sudo", "admin", "wheel", "adm", "users", "nogroup", "staff", "systemd-journal", "ssh", "_ssh", "lxd",
    "incus-admin", "docker", "libvirt", "sys", "tty", "utmp", "plugdev", "netdev", "dialout", "video", "audio",
    "crontab", "mail", "operator", "bin", "daemon", "sambashare", "lpadmin",
})


def _group_target(command: str, args: Sequence[str]) -> None:
    if len(args) != 2 or args[0] != "--":
        raise _refuse(command, args)
    try:
        name = validate_group_name(args[1])
    except ValidationError as exc:
        raise CommandNotAllowed(str(exc)) from None
    if name != args[1] or name in PROTECTED_GROUP_NAMES:
        raise CommandNotAllowed(f"Group '{args[1]}' cannot be {'created' if command == 'groupadd' else 'deleted'} "
                                "by PyOctopus.")


def groupadd(args: Sequence[str]) -> None:
    """groupadd -- GROUP  (no -g/-o/-r/-p/-f: groupadd picks the next GID from GID_MIN..GID_MAX)"""
    _group_target("groupadd", args)


def groupdel(args: Sequence[str]) -> None:
    """groupdel -- GROUP  (never -f / --force)"""
    _group_target("groupdel", args)


def chage(args: Sequence[str]) -> None:
    """chage --list -- USER  (read-only: account expiry)"""
    if len(args) != 3 or tuple(args[:2]) != ("--list", "--"):
        raise _refuse("chage", args)
    try:
        validate_username(args[2])
    except ValidationError as exc:
        raise CommandNotAllowed(str(exc)) from None


HELPER_SOURCE = open(ssh_key_helper.__file__, encoding="utf-8").read()
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


def _expected_hash(value: str) -> None:
    if value != ssh_key_helper.NO_FILE and not _SHA256_HEX.fullmatch(value):
        raise CommandNotAllowed("Invalid authorized_keys content hash.")


def python3(args: Sequence[str]) -> None:
    """python3 -I -S -c HELPER_SOURCE list | add HASH | remove FINGERPRINT HASH"""
    if list(args[:3]) != ["-I", "-S", "-c"] or len(args) < 5 or args[3] != HELPER_SOURCE:
        raise CommandNotAllowed("python3 may only run PyOctopus's own authorized_keys helper.")
    op, rest = args[4], list(args[5:])
    if op == "list" and not rest:
        return
    if op == "add" and len(rest) == 1:
        _expected_hash(rest[0])
        return
    if op == "remove" and len(rest) == 2 and _FINGERPRINT.fullmatch(rest[0]):
        _expected_hash(rest[1])
        return
    raise CommandNotAllowed(f"Unknown authorized_keys helper operation: {[op, *rest]!r}.")


def sshd(args: Sequence[str]) -> None:
    """sshd -T -C user=USER,host=localhost,addr=127.0.0.1  (read-only configuration test)"""
    if len(args) != 3 or list(args[:2]) != ["-T", "-C"]:
        raise _refuse("sshd", args)
    prefix, suffix = "user=", ",host=localhost,addr=127.0.0.1"
    spec = args[2]
    if not (spec.startswith(prefix) and spec.endswith(suffix)):
        raise _refuse("sshd", args)
    try:
        validate_username(spec[len(prefix):-len(suffix)])
    except ValidationError as exc:
        raise CommandNotAllowed(str(exc)) from None


# ---- systemctl (Service Management, Stage 5.1; the dashboard and preflight use the read-only shapes)

SYSTEMCTL_PROPERTIES = ("Id,LoadState,ActiveState,SubState,UnitFileState,Description,CanStart,CanStop,"
                        "FragmentPath,MainPID")
SYSTEMCTL_FIXED = (
    ("--version",),
    ("list-units", "--type=service", "--state=running,failed", "--no-legend", "--no-pager", "--plain"),
    ("list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"),
    ("list-unit-files", "--type=service", "--no-legend", "--no-pager"),
)
# Followed by "-- UNIT.service". Read-only first, then the five state changes (run with sudo).
SYSTEMCTL_UNIT_SHAPES = (
    ("is-active",), ("is-enabled",), ("status", "--no-pager", "--lines=20"),
    ("show", f"--property={SYSTEMCTL_PROPERTIES}"),
    ("start",), ("stop",), ("restart",), ("enable",), ("disable",),
)


def systemctl(args: Sequence[str]) -> None:
    """Only the shapes above: never mask/unmask, daemon-reload, isolate, reboot/poweroff/halt,
    a target or a wildcard, and every unit is a validated NAME[@INSTANCE].service after '--'."""
    if tuple(args) in SYSTEMCTL_FIXED:
        return
    for shape in SYSTEMCTL_UNIT_SHAPES:
        if tuple(args[:-2]) == shape and len(args) == len(shape) + 2 and args[-2] == "--":
            try:
                validate_service_unit(args[-1])
            except ValidationError as exc:
                raise CommandNotAllowed(str(exc)) from None
            return
    raise _refuse("systemctl", args)


# ---- ufw (Firewall Management, Stage 6.1; the dashboard uses 'ufw status')

UFW_READ = (("status",), ("status", "verbose"), ("status", "numbered"), ("app", "list"), ("--version",),
            ("show", "added"))
UFW_TOGGLE = (("--force", "enable"), ("disable",))


def _exact(value: str, validator) -> None:
    """The argument must already be in the validator's canonical form (no spaces, case or leading zeros)."""
    try:
        canonical = validator(value)
    except ValidationError as exc:
        raise CommandNotAllowed(str(exc)) from None
    if str(canonical) != value:
        raise CommandNotAllowed(f"'{value}' is not in canonical form ({canonical}).")


def ufw(args: Sequence[str]) -> None:
    """Read-only status shapes; enable/disable; allow|deny|limit PORT/PROTO; allow|deny|limit from SOURCE
    to any port PORT proto PROTO; --force delete NUMBER; prepend deny from ADDRESS (Stage 7.2: block one
    host, first among its address family's rules). Never reset, default, route, logging, insert, other
    prepend shapes, app profiles or any other flag."""
    args = list(args)
    if tuple(args) in UFW_READ or tuple(args) in UFW_TOGGLE:
        return
    if len(args) == 4 and args[:3] == ["prepend", "deny", "from"]:
        _exact(args[3], validate_block_address)
        return
    if len(args) == 3 and args[:2] == ["--force", "delete"]:
        _exact(args[2], validate_rule_number)
        return
    if len(args) == 2:
        _exact(args[0], validate_firewall_action)
        port, sep, proto = args[1].partition("/")
        if sep:
            _exact(port, validate_port)
            _exact(proto, validate_protocol)
            return
    if len(args) == 9 and args[1] == "from" and args[3:6] == ["to", "any", "port"] and args[7] == "proto":
        _exact(args[0], validate_firewall_action)
        _exact(args[2], validate_firewall_source)
        _exact(args[6], validate_port)
        _exact(args[8], validate_protocol)
        return
    raise _refuse("ufw", args)


# ---- journalctl (Security, Stage 7.1): log lines of the last 24 hours, read-only

JOURNALCTL_SSH = ("--unit=ssh.service", "--unit=sshd.service", "--since=-24h", "--output=short-iso",
                  "--no-pager", "--quiet")
# The auth and authpriv syslog facilities (4, 10): su, sudo, login and PAM messages, for local
# authentication failures when /var/log/auth.log cannot be read.
JOURNALCTL_AUTH = ("SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10", "--since=-24h", "--output=short-iso",
                   "--no-pager", "--quiet")


def journalctl(args: Sequence[str]) -> None:
    """Exactly two shapes: the SSH units' journal and the auth/authpriv facilities' journal, each for
    the last 24 hours. Never --vacuum, --rotate, --flush, other units or matches, or any other option."""
    if tuple(args) not in (JOURNALCTL_SSH, JOURNALCTL_AUTH):
        raise _refuse("journalctl", args)


# Commands that may run only as a (non-root) target user, never as root; see CommandRunner.build_argv.
AS_USER_ONLY = frozenset({"python3"})

# ---- sudo's list mode (User & Access details): one account's effective sudo rules, read-only.
# sudo is not an allowlisted command of CommandRunner.run(): only CommandRunner.list_sudo_rules()
# runs it, as 'sudo -n -l -U USER', after this rule.

SUDO_LIST = ("-l", "-U")


def sudo_list(args: Sequence[str]) -> None:
    """Exactly ``-l -U USER``: list mode only, never a command (to check or to run), -u, -g, -ll,
    -e, -v, -k or any other option."""
    if len(args) != 3 or tuple(args[:2]) != SUDO_LIST:
        raise _refuse("sudo", args)
    _exact(args[2], validate_username)


ARGUMENT_RULES: dict[str, Rule] = {
    "useradd": useradd,
    "usermod": usermod,
    "userdel": userdel,
    "gpasswd": gpasswd,
    "passwd": passwd,
    "chage": chage,
    "python3": python3,
    "sshd": sshd,
    "systemctl": systemctl,
    "ufw": ufw,
    "journalctl": journalctl,
    "groupadd": groupadd,
    "groupdel": groupdel,
}
# Shapes that may only run attached to the terminal, behind 'sudo -k' (CommandRunner.run_reauthenticated).
INTERACTIVE_RULES: dict[str, Rule] = {"passwd": passwd_interactive}
