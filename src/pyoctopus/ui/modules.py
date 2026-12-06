"""The seven approved PyOctopus modules, in navigation order.

``key`` is the module number (1–7), which is also its shortcut key. It is not a development
stage. ``stage`` is the development stage that builds the module, when it is confirmed; None
means "a later development stage" whose number has not been fixed.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModuleInfo:
    key: str
    id: str
    title: str
    stage: int | None
    planned: tuple[str, ...]


MODULES: tuple[ModuleInfo, ...] = (
    ModuleInfo("1", "dashboard", "Dashboard", 3, (
        "Host, OS, uptime and privilege summary",
        "CPU, memory and disk usage at a glance",
        "Firewall state and failed SSH logins (last 24 h)",
        "Most recent audited actions",
    )),
    ModuleInfo("2", "monitoring", "System Monitoring", 3, (
        "Live per-core CPU, memory/swap, disk and network I/O",
        "Process list with sorting and filtering",
        "Terminate a process (confirmed and audited)",
    )),
    ModuleInfo("3", "users", "User & Access", 4, (
        "List local users and their account details",
        "List local groups and their members",
        "Create users and modify supported account properties",
        "Lock and unlock accounts",
        "Add and remove supplementary group membership",
        "Set passwords (after re-authenticating) and create or delete groups",
    )),
    ModuleInfo("4", "services", "Service Management", 5, (
        "List systemd services with active/enabled state",
        "Start, stop, restart, enable and disable services",
        "Service status and recent journal entries",
    )),
    ModuleInfo("5", "firewall", "Firewall", 6, (
        "UFW status, enable and disable",
        "Allow/deny ports and source addresses",
        "List and delete numbered rules",
    )),
    ModuleInfo("6", "security", "Security", 7, (
        "SSH login monitoring and brute-force detection",
        "Security configuration checks with recommendations",
        "Administrator-initiated IP blocking via the firewall module",
    )),
    ModuleInfo("7", "audit", "Audit & Reporting", 8, (
        "Searchable audit log of every administrative action",
        "Security, activity and system-health reports",
        "Export to Markdown, JSON or CSV",
    )),
)

MODULE_IDS = tuple(module.id for module in MODULES)
