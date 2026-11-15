"""Audit trail shared by every module.

Usage in a service::

    with audit.record(module="users", action="user.create", target=name, privileged=True) as entry:
        result = runner.run(argv, privileged=True)
        entry.finish(result)

The entry is written as ``pending`` before the command runs and updated with
the real outcome afterwards. If the block raises, the entry is closed as
``error``; if the process dies, the ``pending`` row remains as evidence.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from typing import Any

from pyoctopus.core.clock import utc_now_iso
from pyoctopus.core.results import CommandResult, Outcome
from pyoctopus.db.database import Database
from pyoctopus.db.repositories import AuditRepository

MODULES = ("dashboard", "monitoring", "users", "services", "firewall", "security", "audit", "system")
MAX_MESSAGE_LENGTH = 2000


class AuditEntry:
    def __init__(self, service: AuditService, audit_id: int) -> None:
        self._service = service
        self.id = audit_id
        self.outcome: Outcome | None = None

    @property
    def finished(self) -> bool:
        return self.outcome is not None

    def finish(self, result: CommandResult, message: str | None = None,
               details: dict[str, Any] | None = None, command: Sequence[str] | None = None) -> None:
        """Close the entry with the outcome of an executed command.

        ``command`` replaces the recorded argv when the effective one is not useful to store as is
        (the SSH-key helper's full source is recorded as a short, identifying placeholder).
        """
        if message is None and not result.ok:
            message = (result.stderr or result.stdout).strip()
        self._close(result.outcome, message, result.returncode, list(command or result.argv), details)

    def finish_outcome(self, outcome: Outcome, message: str | None = None, *,
                       return_code: int | None = None, details: dict[str, Any] | None = None) -> None:
        """Close the entry without a command result, e.g. validation rejected or user cancelled."""
        self._close(outcome, message, return_code, None, details)

    def _close(self, outcome, message, return_code, command, details) -> None:
        if self.finished:
            raise RuntimeError(f"Audit entry {self.id} already finished as {self.outcome}.")
        if outcome is Outcome.PENDING:
            raise ValueError("An audit entry cannot be finished as pending.")
        if message:
            message = message[:MAX_MESSAGE_LENGTH]
        self._service.repo.finish(self.id, finished_at=self._service.clock(), outcome=outcome.value,
                                  return_code=return_code, message=message or None,
                                  command=command, details=details)
        self.outcome = outcome


class AuditService:
    def __init__(self, db: Database, actor: str, clock: Callable[[], str] = utc_now_iso) -> None:
        self.repo = AuditRepository(db)
        self.actor = actor
        self.clock = clock

    @contextmanager
    def record(self, *, module: str, action: str, target: str | None = None,
               command: Sequence[str] | None = None, privileged: bool = False,
               details: dict[str, Any] | None = None) -> Iterator[AuditEntry]:
        if module not in MODULES:
            raise ValueError(f"Unknown audit module '{module}'.")
        audit_id = self.repo.insert_pending(started_at=self.clock(), actor=self.actor, module=module,
                                            action=action, target=target, command=command,
                                            is_privileged=privileged, details=details)
        entry = AuditEntry(self, audit_id)
        try:
            yield entry
        except BaseException as exc:
            if not entry.finished:
                entry.finish_outcome(Outcome.ERROR, f"{type(exc).__name__}: {exc}")
            raise
        if not entry.finished:
            entry.finish_outcome(Outcome.ERROR, "Action ended without reporting an outcome.")

    def record_cancelled(self, *, module: str, action: str, target: str | None = None,
                         command: Sequence[str] | None = None, privileged: bool = False,
                         details: dict[str, Any] | None = None) -> int:
        """Record that the administrator declined a confirmation; nothing was executed."""
        with self.record(module=module, action=action, target=target, command=command,
                         privileged=privileged, details=details) as entry:
            entry.finish_outcome(Outcome.CANCELLED, "Cancelled by administrator at confirmation.")
        return entry.id

    def recent(self, limit: int = 50, *, module: str | None = None,
               outcome: str | None = None) -> list[dict[str, Any]]:
        return self.repo.recent(limit, module=module, outcome=outcome)
