"""Start-up environment checks.

Preflight only reads state; it never changes the system. Each check reports
ok / warning / error with a message the administrator can act on.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pyoctopus.core.privilege import LOG_READER_GROUPS, PrivilegeStatus
from pyoctopus.core.runner import SAFE_PATH, Runner

SUPPORTED_DISTROS = ("ubuntu", "debian")
MIN_PYTHON = (3, 11)

# Tools the approved modules depend on, mapped to the module that needs them.
REQUIRED_TOOLS: dict[str, str] = {
    "systemctl": "Service Management",
    "journalctl": "Security Management (SSH log monitoring)",
    "ufw": "Firewall Management",
    "ss": "Security Management (listening ports)",
    "useradd": "User & Access Management",
    "usermod": "User & Access Management",
    "sudo": "privileged actions",
    "loginctl": "System Monitoring (session list fallback)",
    "kill": "System Monitoring (terminating other users' processes)",
}


@dataclass(frozen=True)
class PreflightCheck:
    name: str
    status: str  # "ok" | "warning" | "error"
    message: str


def read_os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    data: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return data
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key and not key.startswith("#"):
            data[key] = value.strip().strip('"').strip("'")
    return data


def check_os(os_release: dict[str, str]) -> PreflightCheck:
    distro = os_release.get("ID", "").lower()
    like = os_release.get("ID_LIKE", "").lower().split()
    pretty = os_release.get("PRETTY_NAME", "unknown OS")
    if distro in SUPPORTED_DISTROS or any(d in like for d in SUPPORTED_DISTROS):
        return PreflightCheck("os", "ok", pretty)
    return PreflightCheck("os", "warning", f"{pretty} is not Ubuntu/Debian; PyOctopus is not tested on it.")


def check_python(version: tuple[int, ...] = tuple(sys.version_info[:3])) -> PreflightCheck:
    text = ".".join(map(str, version))
    if tuple(version[:2]) >= MIN_PYTHON:
        return PreflightCheck("python", "ok", f"Python {text}")
    return PreflightCheck("python", "error", f"Python {text} is older than the required 3.11.")


def check_tools(which: Callable[..., str | None]) -> list[PreflightCheck]:
    checks = []
    for tool, needed_by in REQUIRED_TOOLS.items():
        if which(tool, path=SAFE_PATH):
            checks.append(PreflightCheck(f"tool:{tool}", "ok", f"{tool} found"))
        else:
            checks.append(PreflightCheck(f"tool:{tool}", "warning", f"{tool} not installed (needed by {needed_by})."))
    return checks


def check_privileges(status: PrivilegeStatus) -> list[PreflightCheck]:
    checks = []
    if status.is_root:
        checks.append(PreflightCheck("privilege", "warning",
                                     "Running as root. Run PyOctopus as a normal user; it uses sudo only when needed."))
    elif status.sudo_cached:
        checks.append(PreflightCheck("privilege", "ok",
                                     "Non-interactive sudo probe succeeded (credentials cached). Each "
                                     "administrative command is still checked by sudoers and may be refused."))
    elif not status.in_admin_group:
        # sudo rights can also come from a sudoers rule; /etc/sudoers is not readable
        # without root, so access is unknown until the user authenticates.
        checks.append(PreflightCheck("privilege", "warning",
                                     f"Could not confirm sudo access for '{status.user}': not in the sudo group "
                                     "and sudo is not authenticated. If a sudoers rule grants access, press 'a' "
                                     "to authenticate; otherwise administrative actions will be refused."))
    else:
        checks.append(PreflightCheck("privilege", "warning",
                                     "sudo is not authenticated yet. Press 'a' to authenticate before administrative actions."))
    if status.can_read_logs:
        checks.append(PreflightCheck("log_access", "ok", "Can read system logs."))
    else:
        groups = " or ".join(sorted(LOG_READER_GROUPS))
        checks.append(PreflightCheck("log_access", "warning",
                                     f"Not in {groups} group; SSH log monitoring will not see system logs."))
    return checks


def check_firewall_conflict(runner: Runner, which: Callable[..., str | None]) -> PreflightCheck:
    if not which("firewall-cmd", path=SAFE_PATH):
        return PreflightCheck("firewall_backend", "ok", "firewalld not installed; UFW is the only firewall frontend.")
    result = runner.run(["systemctl", "is-active", "--", "firewalld.service"], timeout=10)
    if result.stdout.strip() == "active":
        return PreflightCheck("firewall_backend", "warning",
                              "firewalld is active. PyOctopus manages UFW; running both firewall frontends conflicts.")
    return PreflightCheck("firewall_backend", "ok", "firewalld installed but not active.")


def run_preflight(
    runner: Runner,
    status: PrivilegeStatus,
    which: Callable[..., str | None],
    os_release_path: Path = Path("/etc/os-release"),
) -> list[PreflightCheck]:
    return [
        check_os(read_os_release(os_release_path)),
        check_python(),
        *check_tools(which),
        *check_privileges(status),
        check_firewall_conflict(runner, which),
    ]
