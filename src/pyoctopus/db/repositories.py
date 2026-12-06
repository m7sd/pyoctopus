"""Data access for the six PyOctopus tables.

Repositories contain SQL only; they make no decisions. Services and the
AuditService decide what to record.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from typing import Any

from pyoctopus.core.clock import utc_now_iso
from pyoctopus.core.errors import DatabaseError
from pyoctopus.db.database import Database


def _json(value: Any) -> str | None:
    return None if value is None else json.dumps(value, sort_keys=True, default=str)


def _insert(db: Database, table: str, values: dict[str, Any], *, or_ignore: bool = False) -> int | None:
    columns = ", ".join(values)
    marks = ", ".join("?" for _ in values)
    verb = "INSERT OR IGNORE" if or_ignore else "INSERT"
    try:
        with db.transaction() as conn:
            cursor = conn.execute(f"{verb} INTO {table} ({columns}) VALUES ({marks})", tuple(values.values()))
            return cursor.lastrowid if cursor.rowcount else None
    except sqlite3.Error as exc:
        raise DatabaseError(f"Could not write to {table}: {exc}") from exc


def _recent(db: Database, table: str, order_column: str, limit: int,
            filters: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    where, params = [], []
    for column, value in (filters or {}).items():
        if value is not None:
            where.append(f"{column} = ?")
            params.append(value)
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    sql = f"SELECT * FROM {table} {clause} ORDER BY {order_column} DESC, id DESC LIMIT ?"
    return db.query(sql, (*params, limit))


class AuditRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def insert_pending(self, *, started_at: str, actor: str, module: str, action: str,
                       target: str | None, command: Sequence[str] | None,
                       is_privileged: bool, details: dict[str, Any] | None) -> int:
        audit_id = _insert(self.db, "audit_logs", {
            "started_at": started_at,
            "actor": actor,
            "module": module,
            "action": action,
            "target": target,
            "command": _json(list(command)) if command is not None else None,
            "is_privileged": int(is_privileged),
            "outcome": "pending",
            "details": _json(details),
        })
        assert audit_id is not None
        return audit_id

    def finish(self, audit_id: int, *, finished_at: str, outcome: str, return_code: int | None,
               message: str | None, command: Sequence[str] | None = None,
               details: dict[str, Any] | None = None) -> None:
        sets = ["finished_at = ?", "outcome = ?", "return_code = ?", "message = ?"]
        params: list[Any] = [finished_at, outcome, return_code, message]
        if command is not None:
            sets.append("command = ?")
            params.append(_json(list(command)))
        if details is not None:
            sets.append("details = ?")
            params.append(_json(details))
        try:
            with self.db.transaction() as conn:
                conn.execute(f"UPDATE audit_logs SET {', '.join(sets)} WHERE id = ?", (*params, audit_id))
        except sqlite3.Error as exc:
            raise DatabaseError(f"Could not update audit entry {audit_id}: {exc}") from exc

    def get(self, audit_id: int) -> dict[str, Any] | None:
        rows = self.db.query("SELECT * FROM audit_logs WHERE id = ?", (audit_id,))
        return rows[0] if rows else None

    def recent(self, limit: int = 50, *, module: str | None = None,
               outcome: str | None = None) -> list[dict[str, Any]]:
        return _recent(self.db, "audit_logs", "started_at", limit, {"module": module, "outcome": outcome})


class FirewallActionRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def add(self, *, audit_id: int, operation: str, direction: str | None = None, port: int | None = None,
            protocol: str | None = None, source: str | None = None, rule_text: str | None = None,
            backend: str = "ufw") -> int:
        return _insert(self.db, "firewall_actions", {
            "audit_id": audit_id, "backend": backend, "operation": operation, "direction": direction,
            "port": port, "protocol": protocol, "source": source, "rule_text": rule_text,
        })

    def for_audit(self, audit_id: int) -> list[dict[str, Any]]:
        return self.db.query("SELECT * FROM firewall_actions WHERE audit_id = ? ORDER BY id", (audit_id,))


class UserActivityRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def add(self, *, audit_id: int, username: str | None, operation: str, group_name: str | None = None) -> int:
        return _insert(self.db, "user_activity", {
            "audit_id": audit_id, "username": username, "operation": operation, "group_name": group_name,
        })

    def for_user(self, username: str, limit: int = 50) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT ua.*, a.started_at, a.outcome FROM user_activity ua "
            "JOIN audit_logs a ON a.id = ua.audit_id WHERE ua.username = ? "
            "ORDER BY a.started_at DESC LIMIT ?", (username, limit))


class SecurityEventRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def add(self, *, source: str, event_type: str, severity: str, event_time: str | None = None,
            src_ip: str | None = None, username: str | None = None, count: int = 1,
            message: str | None = None, fingerprint: str | None = None,
            detected_at: str | None = None) -> int | None:
        """Insert an event; returns None when an event with the same fingerprint already exists."""
        return _insert(self.db, "security_events", {
            "detected_at": detected_at or utc_now_iso(), "event_time": event_time, "source": source,
            "event_type": event_type, "severity": severity, "src_ip": src_ip, "username": username,
            "count": count, "message": message, "fingerprint": fingerprint,
        }, or_ignore=True)

    def recent(self, limit: int = 50, *, event_type: str | None = None,
               severity: str | None = None) -> list[dict[str, Any]]:
        return _recent(self.db, "security_events", "detected_at", limit,
                       {"event_type": event_type, "severity": severity})


class SystemEventRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def add(self, *, event_type: str, severity: str, message: str | None = None,
            metrics: dict[str, Any] | None = None, occurred_at: str | None = None) -> int:
        return _insert(self.db, "system_events", {
            "occurred_at": occurred_at or utc_now_iso(), "event_type": event_type,
            "severity": severity, "message": message, "metrics": _json(metrics),
        })

    def recent(self, limit: int = 50, *, event_type: str | None = None) -> list[dict[str, Any]]:
        return _recent(self.db, "system_events", "occurred_at", limit, {"event_type": event_type})

    def recent_alerts(self, limit: int = 10) -> list[dict[str, Any]]:
        """Warnings and errors, excluding start-up preflight notices (shown as notifications instead)."""
        return self.db.query(
            "SELECT * FROM system_events WHERE severity IN ('warning', 'error') AND event_type != 'preflight' "
            "ORDER BY occurred_at DESC, id DESC LIMIT ?", (limit,))


class ReportRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    def add(self, *, report_type: str, format: str, audit_id: int | None = None,
            period_start: str | None = None, period_end: str | None = None, file_path: str | None = None,
            summary: dict[str, Any] | None = None, sha256: str | None = None,
            created_at: str | None = None) -> int:
        return _insert(self.db, "reports", {
            "created_at": created_at or utc_now_iso(), "audit_id": audit_id, "report_type": report_type,
            "period_start": period_start, "period_end": period_end, "format": format,
            "file_path": file_path, "summary": _json(summary), "sha256": sha256,
        })

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        return _recent(self.db, "reports", "created_at", limit)
