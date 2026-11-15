"""Who is running PyOctopus and what they are allowed to do.

PyOctopus runs as an ordinary user. Commands that change the system are run
through ``sudo -n``, which fails immediately instead of prompting when no
cached credentials exist. The user refreshes credentials explicitly with
``sudo -v`` while the TUI is suspended (see PyOctopusApp.action_authenticate).
"""

from __future__ import annotations

import getpass
import grp
import os
import pwd
import socket
from dataclasses import dataclass

from pyoctopus.core.runner import Runner

# Membership in either group lets an unprivileged user read the system journal / auth.log.
LOG_READER_GROUPS = frozenset({"adm", "systemd-journal"})
ADMIN_GROUPS = frozenset({"sudo"})


@dataclass(frozen=True)
class PrivilegeStatus:
    user: str
    hostname: str
    is_root: bool
    groups: frozenset[str]
    sudo_cached: bool

    @property
    def can_read_logs(self) -> bool:
        return self.is_root or bool(self.groups & LOG_READER_GROUPS)

    @property
    def in_admin_group(self) -> bool:
        return self.is_root or bool(self.groups & ADMIN_GROUPS)

    @property
    def label(self) -> str:
        if self.is_root:
            return "root (not recommended)"
        if self.sudo_cached:
            return "user + sudo authenticated"
        return "user (sudo not authenticated)"


def invoking_user() -> str:
    """The human login behind this session, even when started through sudo."""
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if sudo_user:
        return sudo_user
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return getpass.getuser()


def session_accounts() -> frozenset[str]:
    """Accounts the current session depends on: the invoking user and the account the process runs as."""
    names = {invoking_user()}
    try:
        names.add(pwd.getpwuid(os.getuid()).pw_name)
    except KeyError:
        pass
    return frozenset(names)


def current_group_names() -> frozenset[str]:
    names = set()
    for gid in {os.getegid(), *os.getgroups()}:
        try:
            names.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            continue
    return frozenset(names)


def sudo_credentials_cached(runner: Runner) -> bool:
    """True if a privileged command can run now without a password prompt."""
    if runner.is_root:
        return True
    return runner.run(["true"], privileged=True, timeout=10).ok


def detect_privileges(runner: Runner, sudo_cached: bool | None = None) -> PrivilegeStatus:
    return PrivilegeStatus(
        user=invoking_user(),
        hostname=socket.gethostname(),
        is_root=runner.is_root,
        groups=current_group_names(),
        sudo_cached=sudo_credentials_cached(runner) if sudo_cached is None else sudo_cached,
    )
