"""Controlled execution of Linux commands.

This is the only module in PyOctopus that imports ``subprocess``. Every
command goes through ``CommandRunner.run`` which enforces:

* argument lists only (``shell=False``), so user input is never parsed by a shell;
* an allowlist of executable names, resolved against a fixed system PATH;
* for the account-management commands, an exact argument shape (core/command_rules.py);
* a minimal, locale-neutral environment so output can be parsed reliably;
* a timeout on every call, with stdin closed so no command can block on a prompt;
* privilege escalation only through ``sudo -n`` (never prompts, never stores a password);
* ``as_user``: ``sudo -n -u USER --`` for the one command that must run as a target user, never
  root (the authorized_keys helper, Stage 4.6).

Runtime failures (missing binary, non-zero exit, timeout, sudo refusal) are
returned as a ``CommandResult`` so the caller can audit the real outcome.
Output is decoded as UTF-8; undecodable bytes become U+FFFD instead of raising.
Only invalid requests (empty argv, NUL bytes, command not on the allowlist,
arguments outside the command's rule) raise CommandNotAllowed, and they raise
before any process is started.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable, Iterable, Sequence
from typing import Protocol

from pyoctopus.core.command_rules import ARGUMENT_RULES, AS_USER_ONLY
from pyoctopus.core.errors import CommandNotAllowed
from pyoctopus.core.results import CommandResult, Outcome

log = logging.getLogger(__name__)

SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_TARGET_USER = re.compile(r"[a-z_][a-z0-9_-]*\$?")

# Each stage adds the executables its module needs, and nothing more.
DEFAULT_ALLOWED_COMMANDS: frozenset[str] = frozenset({
    "true",        # used with sudo -n to test whether sudo credentials are cached
    "systemctl",
    "loginctl",    # read-only session listing (Stage 3 sessions fallback)
    "ufw",         # Stage 3 runs only 'ufw status'; rule changes arrive with the Firewall module
    "kill",        # fixed template 'kill -s TERM <validated pid>' (ProcessTerminator.kill_command)
    # Stage 4 (User & Access): each is allowed only in the exact shapes of core/command_rules.py.
    "useradd", "usermod", "userdel", "gpasswd",
    "passwd",      # read-only: 'passwd --status --all'
    "chage",       # read-only: 'chage --list -- <user>'
    # Stage 4.6: the authorized_keys helper (exact source, as the target user only) and 'sshd -T'.
    "python3", "sshd",
    # Stage 7.1: the SSH units' journal of the last 24 hours (one read-only shape), when auth.log is unreadable.
    "journalctl",
})

# Classic sudo and sudo-rs (default on Ubuntu 25.10+) word these differently.
_SUDO_DENIED_MARKERS = (
    "a password is required",
    "interactive authentication is required",
    "a terminal is required",
    "is not in the sudoers file",
    "is not allowed to run sudo",
    "may not run sudo",
)


class Runner(Protocol):
    """Interface implemented by CommandRunner and by the test FakeRunner."""

    def run(
        self,
        argv: Sequence[str],
        *,
        privileged: bool = False,
        timeout: float | None = None,
        input_text: str | None = None,
        as_user: str | None = None,
    ) -> CommandResult: ...

    def refresh_sudo_credentials(self) -> bool: ...

    @property
    def is_root(self) -> bool: ...


class CommandRunner:
    def __init__(
        self,
        allowed_commands: Iterable[str] = DEFAULT_ALLOWED_COMMANDS,
        default_timeout: float = 15.0,
        privileged_timeout: float = 60.0,
        *,
        euid: int | None = None,
        which: Callable[..., str | None] = shutil.which,
        run_process: Callable[..., subprocess.CompletedProcess] | None = None,
    ) -> None:
        self.allowed_commands = frozenset(allowed_commands)
        self.default_timeout = default_timeout
        self.privileged_timeout = privileged_timeout
        self._euid = os.geteuid() if euid is None else euid
        self._which = which
        # Looked up at construction, not import, so tests/conftest.py can block account commands.
        self._run_process = run_process if run_process is not None else subprocess.run

    @property
    def is_root(self) -> bool:
        return self._euid == 0

    @staticmethod
    def environment() -> dict[str, str]:
        return {"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C"}

    def resolve(self, name: str) -> str | None:
        """Return the absolute path of an executable on the safe PATH, or None."""
        return self._which(name, path=SAFE_PATH)

    def build_argv(self, argv: Sequence[str], privileged: bool, as_user: str | None = None) -> list[str]:
        """Validate argv against the allowlist and return the argv that will be executed.

        Raises CommandNotAllowed for empty argv, non-string arguments, arguments
        containing NUL bytes, paths instead of bare command names, commands
        outside the allowlist, or arguments outside the command's rule.
        """
        if not argv:
            raise CommandNotAllowed("Empty command.")
        if not all(isinstance(arg, str) for arg in argv):
            raise CommandNotAllowed("Command arguments must all be strings.")
        if any("\x00" in arg for arg in argv):
            raise CommandNotAllowed("Command arguments must not contain NUL bytes.")
        name = argv[0]
        if "/" in name or name not in self.allowed_commands:
            raise CommandNotAllowed(f"Command '{name}' is not on the PyOctopus allowlist.")
        # The built-in rules always apply: a runner cannot be configured with weaker ones.
        rule = ARGUMENT_RULES.get(name)
        if rule is not None:
            rule(argv[1:])
        if (as_user is not None) != (name in AS_USER_ONLY):
            raise CommandNotAllowed(f"'{name}' must run {'as a target user' if name in AS_USER_ONLY else 'normally'}.")
        if as_user is not None:
            if (not isinstance(as_user, str) or as_user == "root" or len(as_user) > 32
                    or not _TARGET_USER.fullmatch(as_user)):
                raise CommandNotAllowed(f"Cannot run commands as '{as_user}'.")
            return ["sudo", "-n", "-u", as_user, "--", *argv]
        effective = list(argv)
        if privileged and not self.is_root:
            effective = ["sudo", "-n", "--", *effective]
        return effective

    def run(
        self,
        argv: Sequence[str],
        *,
        privileged: bool = False,
        timeout: float | None = None,
        input_text: str | None = None,
        as_user: str | None = None,
    ) -> CommandResult:
        effective = self.build_argv(argv, privileged, as_user)
        privileged = privileged or as_user is not None
        if timeout is None:
            timeout = self.privileged_timeout if privileged else self.default_timeout

        missing = [cmd for cmd in {effective[0], argv[0]} if self.resolve(cmd) is None]
        if missing:
            return self._result(effective, None, "", f"Command not found: {', '.join(sorted(missing))}",
                                0, Outcome.ERROR, privileged)

        log.debug("run %s (timeout=%ss)", effective, timeout)
        started = time.monotonic()
        try:
            completed = self._run_process(
                effective,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=self.environment(),
                input=input_text,
                stdin=None if input_text is not None else subprocess.DEVNULL,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return self._result(effective, None, "", f"Command timed out after {timeout:g} seconds",
                                _elapsed_ms(started), Outcome.TIMEOUT, privileged)
        except PermissionError as exc:
            return self._result(effective, None, "", f"Permission denied: {exc}",
                                _elapsed_ms(started), Outcome.DENIED, privileged)
        except OSError as exc:
            return self._result(effective, None, "", f"Could not start command: {exc}",
                                _elapsed_ms(started), Outcome.ERROR, privileged)

        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        if completed.returncode == 0:
            outcome = Outcome.SUCCESS
        elif privileged and not self.is_root and _sudo_refused(stderr):
            outcome = Outcome.DENIED
        else:
            outcome = Outcome.FAILURE
        return self._result(effective, completed.returncode, stdout, stderr,
                            _elapsed_ms(started), outcome, privileged)

    def refresh_sudo_credentials(self) -> bool:
        """Run ``sudo -v`` attached to the real terminal so sudo itself asks for the password.

        The caller must have suspended the TUI first. PyOctopus never sees the password.
        """
        if self.is_root:
            return True
        if self.resolve("sudo") is None:
            return False
        try:
            completed = self._run_process(["sudo", "-v"], shell=False, env=self.environment(),
                                          timeout=120, check=False)
        except (subprocess.TimeoutExpired, OSError):
            return False
        return completed.returncode == 0

    @staticmethod
    def _result(argv, returncode, stdout, stderr, duration_ms, outcome, privileged) -> CommandResult:
        return CommandResult(tuple(argv), returncode, stdout, stderr, duration_ms, outcome, privileged)


def _sudo_refused(stderr: str) -> bool:
    text = stderr.lower()
    return text.startswith("sudo:") and any(marker in text for marker in _SUDO_DENIED_MARKERS)


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
