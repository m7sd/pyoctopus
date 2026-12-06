-- Stage 8.2: setting a password and creating/deleting groups (User & Access).
--
-- user_activity gains the 'password_set' operation, and username becomes optional: a group_create or
-- group_delete row concerns a group (group_name), not a user. The existing values and rows are kept.
-- The table is rebuilt the documented way, as in 0002; migrate() runs this file in one transaction.

CREATE TABLE user_activity_new (
    id         INTEGER PRIMARY KEY,
    audit_id   INTEGER NOT NULL REFERENCES audit_logs (id) ON DELETE CASCADE,
    username   TEXT,
    operation  TEXT    NOT NULL CHECK (operation IN
               ('create', 'modify', 'delete', 'lock', 'unlock', 'disable', 'enable',
                'group_add', 'group_remove', 'sudo_grant', 'sudo_revoke',
                'group_create', 'group_delete', 'ssh_key_add', 'ssh_key_remove', 'password_set')),
    group_name TEXT,
    CHECK (username IS NOT NULL OR operation IN ('group_create', 'group_delete'))
);

INSERT INTO user_activity_new (id, audit_id, username, operation, group_name)
    SELECT id, audit_id, username, operation, group_name FROM user_activity;

DROP TABLE user_activity;
ALTER TABLE user_activity_new RENAME TO user_activity;

CREATE INDEX idx_ua_audit    ON user_activity (audit_id);
CREATE INDEX idx_ua_username ON user_activity (username);
