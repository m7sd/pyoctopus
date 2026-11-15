"""Result types returned by the command runner and by services."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Outcome(StrEnum):
    """Outcome of an administrative action. Values match the audit_logs CHECK constraint."""

    PENDING = "pending"
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"
    ERROR = "error"


@dataclass(frozen=True)
class CommandResult:
    """What actually happened when a command was executed.

    ``argv`` is the effective argument list, including any ``sudo`` prefix.
    ``returncode`` is ``None`` when the process never ran or never finished.
    """

    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    outcome: Outcome
    privileged: bool = False

    @property
    def ok(self) -> bool:
        return self.outcome is Outcome.SUCCESS


@dataclass(frozen=True)
class ActionResult:
    """Result of a service-level operation, ready to show in the UI."""

    ok: bool
    message: str
    outcome: Outcome = Outcome.SUCCESS
    details: dict[str, Any] = field(default_factory=dict)
    audit_id: int | None = None
