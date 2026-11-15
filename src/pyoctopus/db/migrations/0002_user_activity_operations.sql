-- Stage 4.1: extend user_activity.operation for the User & Access operations.
--
-- Added: modify (comment / login shell), disable and enable (account expiry, distinct from the
-- password lock/unlock), ssh_key_add and ssh_key_remove. The existing values are unchanged.
--
-- SQLite cannot alter a CHECK constraint, so the table is rebuilt the documented way: create the
-- new table, copy every row (ids kept), drop the old table, rename, recreate the indexes.
-- user_activity is only a child table (nothing references it), and migrate() runs this whole file
-- in one transaction, so a failure leaves the original table and its rows untouched.

CREATE TABLE user_activity_new (
    id         INTEGER PRIMARY KEY,
    audit_id   INTEGER NOT NULL REFERENCES audit_logs (id) ON DELETE CASCADE,
    username   TEXT    NOT NULL,
    operation  TEXT    NOT NULL CHECK (operation IN
               ('create', 'modify', 'delete', 'lock', 'unlock', 'disable', 'enable',
                'group_add', 'group_remove', 'sudo_grant', 'sudo_revoke',
                'group_create', 'group_delete', 'ssh_key_add', 'ssh_key_remove')),
    group_name TEXT
);

INSERT INTO user_activity_new (id, audit_id, username, operation, group_name)
    SELECT id, audit_id, username, operation, group_name FROM user_activity;

DROP TABLE user_activity;
ALTER TABLE user_activity_new RENAME TO user_activity;

CREATE INDEX idx_ua_audit    ON user_activity (audit_id);
CREATE INDEX idx_ua_username ON user_activity (username);
