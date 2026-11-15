-- PyOctopus schema version 1.
-- All timestamps are UTC ISO-8601 text, e.g. 2026-10-19T21:05:03.123Z.
-- audit_logs is the single record of who did what and the real outcome;
-- firewall_actions, user_activity and reports add domain detail linked by audit_id.

CREATE TABLE audit_logs (
    id            INTEGER PRIMARY KEY,
    started_at    TEXT    NOT NULL,
    finished_at   TEXT,
    actor         TEXT    NOT NULL,
    module        TEXT    NOT NULL CHECK (module IN
                  ('dashboard', 'monitoring', 'users', 'services', 'firewall', 'security', 'audit', 'system')),
    action        TEXT    NOT NULL,
    target        TEXT,
    command       TEXT,                                   -- JSON array of the executed argv; never secrets
    is_privileged INTEGER NOT NULL DEFAULT 0 CHECK (is_privileged IN (0, 1)),
    outcome       TEXT    NOT NULL DEFAULT 'pending' CHECK (outcome IN
                  ('pending', 'success', 'failure', 'denied', 'cancelled', 'timeout', 'error')),
    return_code   INTEGER,
    message       TEXT,
    details       TEXT                                    -- JSON object
);
CREATE INDEX idx_audit_started       ON audit_logs (started_at);
CREATE INDEX idx_audit_module_action ON audit_logs (module, action);
CREATE INDEX idx_audit_outcome       ON audit_logs (outcome);

CREATE TABLE firewall_actions (
    id         INTEGER PRIMARY KEY,
    audit_id   INTEGER NOT NULL REFERENCES audit_logs (id) ON DELETE CASCADE,
    backend    TEXT    NOT NULL DEFAULT 'ufw',
    operation  TEXT    NOT NULL CHECK (operation IN
               ('enable', 'disable', 'allow', 'deny', 'reject', 'limit', 'delete', 'reload', 'default_policy')),
    direction  TEXT    CHECK (direction IN ('in', 'out')),
    port       INTEGER CHECK (port BETWEEN 1 AND 65535),
    protocol   TEXT    CHECK (protocol IN ('tcp', 'udp', 'any')),
    source     TEXT,
    rule_text  TEXT
);
CREATE INDEX idx_fw_audit ON firewall_actions (audit_id);

CREATE TABLE user_activity (
    id         INTEGER PRIMARY KEY,
    audit_id   INTEGER NOT NULL REFERENCES audit_logs (id) ON DELETE CASCADE,
    username   TEXT    NOT NULL,
    operation  TEXT    NOT NULL CHECK (operation IN
               ('create', 'delete', 'lock', 'unlock', 'group_add', 'group_remove',
                'sudo_grant', 'sudo_revoke', 'group_create', 'group_delete')),
    group_name TEXT
);
CREATE INDEX idx_ua_audit    ON user_activity (audit_id);
CREATE INDEX idx_ua_username ON user_activity (username);

CREATE TABLE security_events (
    id           INTEGER PRIMARY KEY,
    detected_at  TEXT    NOT NULL,
    event_time   TEXT,
    source       TEXT    NOT NULL CHECK (source IN ('authlog', 'journal', 'config_check')),
    event_type   TEXT    NOT NULL,
    severity     TEXT    NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    src_ip       TEXT,
    username     TEXT,
    count        INTEGER NOT NULL DEFAULT 1 CHECK (count >= 1),
    message      TEXT,
    fingerprint  TEXT    UNIQUE,                          -- makes re-scanning the same log idempotent
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1))
);
CREATE INDEX idx_sec_detected ON security_events (detected_at);
CREATE INDEX idx_sec_ip       ON security_events (src_ip);
CREATE INDEX idx_sec_type     ON security_events (event_type, severity);

CREATE TABLE system_events (
    id          INTEGER PRIMARY KEY,
    occurred_at TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'error')),
    message     TEXT,
    metrics     TEXT                                      -- JSON object
);
CREATE INDEX idx_sys_occurred ON system_events (occurred_at);

CREATE TABLE reports (
    id           INTEGER PRIMARY KEY,
    created_at   TEXT NOT NULL,
    audit_id     INTEGER REFERENCES audit_logs (id) ON DELETE SET NULL,
    report_type  TEXT NOT NULL CHECK (report_type IN ('security_posture', 'audit_activity', 'system_health')),
    period_start TEXT,
    period_end   TEXT,
    format       TEXT NOT NULL CHECK (format IN ('md', 'json', 'csv')),
    file_path    TEXT,
    summary      TEXT,                                    -- JSON object
    sha256       TEXT
);
CREATE INDEX idx_reports_created ON reports (created_at);
