import json
import sqlite3
import uuid
from pathlib import Path

from common import expand_path, utcnow


class LocalStore:
    def __init__(self, db_path):
        self.db_path = expand_path(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def _init_schema(self):
        schema_path = Path(__file__).resolve().parent / "schema.sql"
        self.conn.executescript(schema_path.read_text(encoding="utf-8"))
        self._migrate()
        self.conn.commit()

    def _migrate(self):
        cols = {
            r["name"]
            for r in self.conn.execute("PRAGMA table_info(audit_log)").fetchall()
        }
        if "auto_approved" not in cols:
            self.conn.execute(
                "ALTER TABLE audit_log ADD COLUMN auto_approved INTEGER NOT NULL DEFAULT 0"
            )

    def create_session(self, session_id, trigger_name, os_version="unknown"):
        self.conn.execute(
            "INSERT INTO sessions(id, timestamp, trigger_name, os_version, status) VALUES(?,?,?,?,?)",
            (session_id, utcnow(), trigger_name, os_version, "collected"),
        )
        self.conn.commit()

    def set_session_os(self, session_id, os_version):
        self.conn.execute(
            "UPDATE sessions SET os_version=? WHERE id=?", (os_version, session_id)
        )
        self.conn.commit()

    def set_session_status(self, session_id, status):
        self.conn.execute(
            "UPDATE sessions SET status=? WHERE id=?", (status, session_id)
        )
        self.conn.commit()

    def set_session_cloud_synced(self, session_id):
        self.conn.execute(
            "UPDATE sessions SET cloud_synced=1 WHERE id=?", (session_id,)
        )
        self.conn.commit()

    def add_collected_log(self, session_id, source, content, collected_at):
        self.conn.execute(
            "INSERT INTO collected_logs(session_id, source, content, collected_at) VALUES(?,?,?,?)",
            (session_id, source, content, collected_at),
        )
        self.conn.commit()

    def save_ai_response(self, session_id, raw_response, schema_valid, parsed):
        rid = uuid.uuid4().hex[:12]
        p = parsed or {}
        self.conn.execute(
            "INSERT INTO ai_responses(id, session_id, raw_response, schema_valid, "
            "probable_root_cause, confidence, explanation_plain_language, suggested_fix, "
            "fix_requires_privileged_action, recommended_commands, risk_level, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                rid,
                session_id,
                raw_response,
                1 if schema_valid else 0,
                p.get("probable_root_cause"),
                p.get("confidence"),
                p.get("explanation_plain_language"),
                p.get("suggested_fix"),
                1 if p.get("fix_requires_privileged_action") else 0,
                json.dumps(p.get("recommended_commands") or [], ensure_ascii=False),
                p.get("risk_level"),
                utcnow(),
            ),
        )
        self.conn.commit()
        return rid

    def add_audit_entry(self, row):
        self.conn.execute(
            "INSERT INTO audit_log(timestamp, session_id, trigger, logs_collected, sent_to_ai, "
            "ai_response_id, user_approval_requested, user_decision, commands_executed, auto_approved) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                row.get("timestamp", utcnow()),
                row.get("session_id"),
                row.get("trigger"),
                int(row.get("logs_collected") or 0),
                1 if row.get("sent_to_ai") else 0,
                row.get("ai_response_id"),
                1 if row.get("user_approval_requested") else 0,
                row.get("user_decision", "pending"),
                json.dumps(row.get("commands_executed") or [], ensure_ascii=False),
                1 if row.get("auto_approved") else 0,
            ),
        )
        self.conn.commit()

    def add_approval(self, session_id, command, decision, reason=None):
        self.conn.execute(
            "INSERT INTO user_approvals(timestamp, session_id, command, decision, reason) VALUES(?,?,?,?,?)",
            (utcnow(), session_id, command, decision, reason),
        )
        self.conn.commit()

    def list_sessions(self, limit=20):
        rows = self.conn.execute(
            "SELECT id, timestamp, trigger_name, os_version, status, cloud_synced "
            "FROM sessions ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_session(self, session_id):
        s = self.conn.execute(
            "SELECT * FROM sessions WHERE id=?", (session_id,)
        ).fetchone()
        if not s:
            return None
        out = dict(s)
        out["collected_logs"] = [
            dict(r)
            for r in self.conn.execute(
                "SELECT source, content, collected_at FROM collected_logs "
                "WHERE session_id=? ORDER BY id",
                (session_id,),
            )
        ]
        out["ai_responses"] = [
            dict(r)
            for r in self.conn.execute(
                "SELECT * FROM ai_responses WHERE session_id=? ORDER BY created_at",
                (session_id,),
            )
        ]
        out["audit_log"] = [
            dict(r)
            for r in self.conn.execute(
                "SELECT * FROM audit_log WHERE session_id=? ORDER BY id",
                (session_id,),
            )
        ]
        out["user_approvals"] = [
            dict(r)
            for r in self.conn.execute(
                "SELECT * FROM user_approvals WHERE session_id=? ORDER BY id",
                (session_id,),
            )
        ]
        return out
