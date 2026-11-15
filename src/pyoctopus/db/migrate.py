"""Schema migrations based on SQLite's ``PRAGMA user_version``.

Migrations are SQL files named ``NNNN_description.sql`` in the migrations
directory. Each file runs once, in order, inside its own transaction together
with the ``user_version`` update, so a failed migration leaves the database
unchanged.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from importlib import resources

from pyoctopus.core.errors import DatabaseError
from pyoctopus.db.database import Database

_FILENAME = re.compile(r"(\d{4})_[a-z0-9_]+\.sql")


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str


def discover_migrations() -> list[Migration]:
    folder = resources.files("pyoctopus.db") / "migrations"
    found = []
    for entry in folder.iterdir():
        match = _FILENAME.fullmatch(entry.name)
        if match:
            found.append(Migration(int(match.group(1)), entry.name, entry.read_text(encoding="utf-8")))
    found.sort(key=lambda m: m.version)
    versions = [m.version for m in found]
    if versions != list(range(1, len(found) + 1)):
        raise DatabaseError(f"Migration files must be numbered 0001, 0002, ... without gaps; found {versions}.")
    return found


def current_version(db: Database) -> int:
    return db.query("PRAGMA user_version")[0]["user_version"]


def migrate(db: Database, migrations: list[Migration] | None = None) -> int:
    """Apply all pending migrations and return the resulting schema version."""
    migrations = discover_migrations() if migrations is None else migrations
    latest = migrations[-1].version if migrations else 0
    version = current_version(db)
    if version > latest:
        raise DatabaseError(
            f"Database schema version {version} is newer than this PyOctopus supports ({latest})."
        )
    conn = db.connection
    for migration in migrations:
        if migration.version <= version:
            continue
        try:
            conn.executescript(
                f"BEGIN;\n{migration.sql}\nPRAGMA user_version = {migration.version};\nCOMMIT;"
            )
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.rollback()
            raise DatabaseError(f"Migration {migration.name} failed: {exc}") from exc
        version = migration.version
    return version
