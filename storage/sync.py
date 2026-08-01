import os


def cloud_enabled(cfg, force=False):
    return bool(force) or bool(cfg.get("storage", {}).get("cloud", {}).get("enabled", False))


def sync_session(store, cfg, session_id):
    cloud = cfg.get("storage", {}).get("cloud", {})
    dsn_env = cloud.get("postgres_dsn_env", "CLIPROJECT_POSTGRES_DSN")
    dsn = os.environ.get(dsn_env, "").strip()
    if not dsn:
        return {"synced": False, "reason": "{} not set; cloud sync skipped".format(dsn_env)}
    try:
        import psycopg2
    except ImportError:
        return {"synced": False, "reason": "psycopg2 not installed (pip install psycopg2-binary)"}
    try:
        with psycopg2.connect(dsn) as conn:
            cur = conn.cursor()
            _ensure_schema(cur)
            session = store.get_session(session_id)
            if not session:
                return {"synced": False, "reason": "session not found locally"}
            cur.execute(
                "INSERT INTO sessions(id, timestamp, trigger_name, os_version, status, cloud_synced) "
                "VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING",
                (session["id"], session["timestamp"], session["trigger_name"],
                 session["os_version"], session["status"], session["cloud_synced"]),
            )
            for c in session["collected_logs"]:
                cur.execute(
                    "INSERT INTO collected_logs(session_id, source, content, collected_at) "
                    "VALUES(%s,%s,%s,%s)",
                    (session_id, c["source"], c["content"], c["collected_at"]),
                )
            for a in session["ai_responses"]:
                cur.execute(
                    "INSERT INTO ai_responses(id, session_id, raw_response, schema_valid, "
                    "probable_root_cause, confidence, explanation_plain_language, suggested_fix, "
                    "fix_requires_privileged_action, recommended_commands, risk_level, created_at) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING",
                    (a["id"], session_id, a["raw_response"], a["schema_valid"],
                     a["probable_root_cause"], a["confidence"], a["explanation_plain_language"],
                     a["suggested_fix"], a["fix_requires_privileged_action"],
                     a["recommended_commands"], a["risk_level"], a["created_at"]),
                )
            for u in session["audit_log"]:
                cur.execute(
                    "INSERT INTO audit_log(timestamp, session_id, trigger, logs_collected, sent_to_ai, "
                    "ai_response_id, user_approval_requested, user_decision, commands_executed) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (u["timestamp"], session_id, u["trigger"], u["logs_collected"],
                     u["sent_to_ai"], u["ai_response_id"], u["user_approval_requested"],
                     u["user_decision"], u["commands_executed"]),
                )
            for p in session["user_approvals"]:
                cur.execute(
                    "INSERT INTO user_approvals(timestamp, session_id, command, decision, reason) "
                    "VALUES(%s,%s,%s,%s,%s)",
                    (p["timestamp"], session_id, p["command"], p["decision"], p["reason"]),
                )
        return {"synced": True, "session_id": session_id}
    except Exception as e:
        return {"synced": False, "reason": str(e)}


def _ensure_schema(cur):
    cur.execute(
        "CREATE TABLE IF NOT EXISTS sessions ("
        "id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, trigger_name TEXT NOT NULL, "
        "os_version TEXT, status TEXT NOT NULL DEFAULT 'collected', cloud_synced INTEGER NOT NULL DEFAULT 0)"
    )
    cur.execute(
        "CREATE TABLE IF NOT EXISTS collected_logs ("
        "id SERIAL PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE, "
        "source TEXT NOT NULL, content TEXT NOT NULL, collected_at TEXT NOT NULL)"
    )
    cur.execute(
        "CREATE TABLE IF NOT EXISTS ai_responses ("
        "id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE, "
        "raw_response TEXT NOT NULL, schema_valid INTEGER NOT NULL DEFAULT 0, "
        "probable_root_cause TEXT, confidence TEXT, explanation_plain_language TEXT, "
        "suggested_fix TEXT, fix_requires_privileged_action INTEGER NOT NULL DEFAULT 0, "
        "recommended_commands TEXT, risk_level TEXT, created_at TEXT NOT NULL)"
    )
    cur.execute(
        "CREATE TABLE IF NOT EXISTS audit_log ("
        "id SERIAL PRIMARY KEY, timestamp TEXT NOT NULL, "
        "session_id TEXT REFERENCES sessions(id) ON DELETE SET NULL, trigger TEXT NOT NULL, "
        "logs_collected INTEGER NOT NULL DEFAULT 0, sent_to_ai INTEGER NOT NULL DEFAULT 0, "
        "ai_response_id TEXT, user_approval_requested INTEGER NOT NULL DEFAULT 0, "
        "user_decision TEXT NOT NULL DEFAULT 'pending', commands_executed TEXT NOT NULL DEFAULT '[]')"
    )
    cur.execute(
        "CREATE TABLE IF NOT EXISTS user_approvals ("
        "id SERIAL PRIMARY KEY, timestamp TEXT NOT NULL, "
        "session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE, "
        "command TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT)"
    )
