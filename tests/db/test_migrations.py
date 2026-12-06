import sqlite3
import stat

import pytest

from pyoctopus.core.errors import DatabaseError
from pyoctopus.db.database import Database
from pyoctopus.db.migrate import Migration, current_version, discover_migrations, migrate

TABLES = {"audit_logs", "firewall_actions", "user_activity", "security_events", "system_events", "reports"}


def table_names(db):
    return {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}


def test_fresh_database_gets_all_tables(tmp_path):
    db = Database(tmp_path / "x.db")
    assert current_version(db) == 0
    assert migrate(db) == len(discover_migrations())
    assert TABLES <= table_names(db)
    db.close()


def test_migrate_is_idempotent(db):
    version = current_version(db)
    assert migrate(db) == version


def test_database_file_and_directory_are_private(tmp_path):
    path = tmp_path / "nested" / "dir" / "x.db"
    Database(path).close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_pragmas(db):
    assert db.query("PRAGMA foreign_keys")[0]["foreign_keys"] == 1
    assert db.query("PRAGMA journal_mode")[0]["journal_mode"] == "wal"


def test_failed_migration_rolls_back(tmp_path):
    db = Database(tmp_path / "x.db")
    good = Migration(1, "0001_a.sql", "CREATE TABLE a (id INTEGER);")
    bad = Migration(2, "0002_b.sql", "CREATE TABLE b (id INTEGER); THIS IS NOT SQL;")
    with pytest.raises(DatabaseError):
        migrate(db, [good, bad])
    assert current_version(db) == 1
    assert "b" not in table_names(db)
    db.close()


def test_newer_database_is_refused(tmp_path):
    db = Database(tmp_path / "x.db")
    db.connection.execute("PRAGMA user_version = 99")
    with pytest.raises(DatabaseError, match="newer"):
        migrate(db)
    db.close()


def test_outcome_check_constraint(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.connection.execute(
            "INSERT INTO audit_logs (started_at, actor, module, action, outcome) VALUES ('t','a','users','x','maybe')")


def test_module_check_constraint(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.connection.execute(
            "INSERT INTO audit_logs (started_at, actor, module, action) VALUES ('t','a','network','x')")


def test_firewall_port_range_constraint(db):
    db.connection.execute("INSERT INTO audit_logs (id, started_at, actor, module, action) "
                          "VALUES (1, 't', 'a', 'firewall', 'x')")
    with pytest.raises(sqlite3.IntegrityError):
        db.connection.execute("INSERT INTO firewall_actions (audit_id, operation, port) VALUES (1, 'allow', 70000)")


def test_foreign_key_enforced(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.connection.execute("INSERT INTO user_activity (audit_id, username, operation) VALUES (999, 'a', 'lock')")


# ---- 0002: user_activity operations for Stage 4

def v1_database_with_rows(tmp_path):
    """A database as Stage 3 left it: schema version 1, with audit and user_activity rows."""
    db = Database(tmp_path / "v1.db")
    migrate(db, discover_migrations()[:1])
    conn = db.connection
    conn.execute("INSERT INTO audit_logs (id, started_at, actor, module, action, outcome) "
                 "VALUES (7, '2026-10-01T10:00:00Z', 'tester', 'users', 'user.lock', 'success')")
    conn.execute("INSERT INTO user_activity (id, audit_id, username, operation, group_name) "
                 "VALUES (3, 7, 'carol', 'lock', NULL)")
    conn.execute("INSERT INTO user_activity (id, audit_id, username, operation, group_name) "
                 "VALUES (4, 7, 'carol', 'group_add', 'developers')")
    conn.commit()
    return db


def user_activity_rows(db):
    return db.query("SELECT id, audit_id, username, operation, group_name FROM user_activity ORDER BY id")


def test_0002_preserves_existing_rows_and_adds_the_stage_4_operations(tmp_path):
    db = v1_database_with_rows(tmp_path)
    before = user_activity_rows(db)
    assert migrate(db) == len(discover_migrations())
    assert user_activity_rows(db) == before
    for op in ("modify", "disable", "enable", "ssh_key_add", "ssh_key_remove"):
        db.connection.execute("INSERT INTO user_activity (audit_id, username, operation) VALUES (7, 'carol', ?)", (op,))
    with pytest.raises(sqlite3.IntegrityError):
        db.connection.execute("INSERT INTO user_activity (audit_id, username, operation) VALUES (7, 'c', 'format')")
    with pytest.raises(sqlite3.IntegrityError):         # the foreign key survived the rebuild
        db.connection.execute("INSERT INTO user_activity (audit_id, username, operation) VALUES (999, 'c', 'lock')")
    indexes = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='index' "
                                           "AND tbl_name='user_activity'")}
    assert {"idx_ua_audit", "idx_ua_username"} <= indexes
    assert "user_activity_new" not in table_names(db)
    assert db.query("PRAGMA foreign_key_check") == []
    fks = db.query("PRAGMA foreign_key_list(user_activity)")
    assert [(f["table"], f["from"], f["to"], f["on_delete"]) for f in fks] == [("audit_logs", "audit_id", "id",
                                                                                  "CASCADE")]
    db.close()


def test_0002_cascade_delete_still_works(tmp_path):
    db = v1_database_with_rows(tmp_path)
    migrate(db)
    db.connection.execute("DELETE FROM audit_logs WHERE id = 7")
    assert user_activity_rows(db) == []
    db.close()


def test_0002_failure_rolls_back_to_the_intact_v1_table(tmp_path):
    db = v1_database_with_rows(tmp_path)
    before = user_activity_rows(db)
    first, second = discover_migrations()[:2]
    # Fail after the old table has been dropped and the new one renamed: the worst point to fail.
    broken = Migration(2, second.name, second.sql + "\nINSERT INTO no_such_table VALUES (1);")
    with pytest.raises(DatabaseError, match="0002"):
        migrate(db, [first, broken])
    assert current_version(db) == 1
    assert user_activity_rows(db) == before
    assert "user_activity_new" not in table_names(db)
    with pytest.raises(sqlite3.IntegrityError):         # still the v1 constraint
        db.connection.execute("INSERT INTO user_activity (audit_id, username, operation) VALUES (7, 'c', 'modify')")
    db.close()
    # A later, working run upgrades the same file.
    db = Database(tmp_path / "v1.db")
    assert migrate(db) == len(discover_migrations()) and user_activity_rows(db) == before
    db.close()


def test_stage_3_code_refuses_a_migrated_database(tmp_path):
    """Compatibility is one-way, as for every migration: older code must not write to a newer schema."""
    db = v1_database_with_rows(tmp_path)
    migrate(db)
    with pytest.raises(DatabaseError, match="newer"):
        migrate(db, discover_migrations()[:1])
    db.close()


# ---- 0003 (Stage 8.2): password_set, and group rows without a username

def test_0003_adds_password_set_and_group_rows_and_keeps_rows(tmp_path):
    db = v1_database_with_rows(tmp_path)
    before = user_activity_rows(db)
    assert migrate(db) == 3 and user_activity_rows(db) == before
    conn = db.connection
    conn.execute("INSERT INTO user_activity (audit_id, username, operation) VALUES (7, 'alice', 'password_set')")
    conn.execute("INSERT INTO user_activity (audit_id, username, operation, group_name) "
                 "VALUES (7, NULL, 'group_create', 'developers')")
    conn.execute("INSERT INTO user_activity (audit_id, username, operation, group_name) "
                 "VALUES (7, NULL, 'group_delete', 'developers')")
    for sql in ("INSERT INTO user_activity (audit_id, username, operation) VALUES (7, NULL, 'lock')",
                "INSERT INTO user_activity (audit_id, username, operation) VALUES (7, 'a', 'password_reveal')"):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(sql)
    names = {row["name"] for row in db.query("SELECT name FROM sqlite_master WHERE tbl_name = 'user_activity'")}
    assert {"idx_ua_audit", "idx_ua_username"} <= names
    db.close()
