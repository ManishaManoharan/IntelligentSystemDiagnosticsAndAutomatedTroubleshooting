-- cliproject diagnostics database schema (SQLite)
-- Local-first; cloud sync copies the same schema to Postgres after local write.

CREATE TABLE IF NOT EXISTS sessions (
    id            TEXT PRIMARY KEY,
    timestamp     TEXT NOT NULL,
    trigger_name  TEXT NOT NULL,
    os_version    TEXT,
    status        TEXT NOT NULL DEFAULT 'collected',
    cloud_synced  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS collected_logs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id   TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    source       TEXT NOT NULL,
    content      TEXT NOT NULL,
    collected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_responses (
    id                             TEXT PRIMARY KEY,
    session_id                     TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    raw_response                   TEXT NOT NULL,
    schema_valid                   INTEGER NOT NULL DEFAULT 0,
    probable_root_cause            TEXT,
    confidence                     TEXT,
    explanation_plain_language     TEXT,
    suggested_fix                  TEXT,
    fix_requires_privileged_action INTEGER NOT NULL DEFAULT 0,
    recommended_commands           TEXT,
    risk_level                     TEXT,
    created_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp               TEXT NOT NULL,
    session_id              TEXT REFERENCES sessions(id) ON DELETE SET NULL,
    trigger                 TEXT NOT NULL,
    logs_collected          INTEGER NOT NULL DEFAULT 0,
    sent_to_ai              INTEGER NOT NULL DEFAULT 0,
    ai_response_id          TEXT,
    user_approval_requested INTEGER NOT NULL DEFAULT 0,
    user_decision           TEXT NOT NULL DEFAULT 'pending',
    commands_executed       TEXT NOT NULL DEFAULT '[]',
    auto_approved           INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS user_approvals (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT NOT NULL,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    command    TEXT NOT NULL,
    decision   TEXT NOT NULL,
    reason     TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_timestamp ON sessions(timestamp);
CREATE INDEX IF NOT EXISTS idx_collected_logs_session ON collected_logs(session_id);
CREATE INDEX IF NOT EXISTS idx_ai_responses_session ON ai_responses(session_id);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_log(session_id);
