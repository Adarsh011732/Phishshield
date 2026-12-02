"""Transactional scan ledger and analyst decisions for a single deployment."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path


class Ledger:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY, model TEXT NOT NULL, message TEXT NOT NULL,
                    action TEXT NOT NULL, summary TEXT NOT NULL,
                    created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    verdict TEXT, reviewed TEXT,
                    UNIQUE(model,message));
                CREATE INDEX IF NOT EXISTS scans_queue ON scans(action,verdict,id);
            """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def record(self, result):
        # Explanation terms, heatmaps & parsed text can reproduce email PII. Persist numeric summary only.
        _SENSITIVE_KEYS = {"explanation", "token_heatmap", "parsed_evidence", "counterfactual"}
        summary = {k: v for k, v in result.items() if k not in _SENSITIVE_KEYS}
        model_key = result["model_id"] + result.get("inspection_version", "")
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO scans(model,message,action,summary) VALUES(?,?,?,?) "
                       "ON CONFLICT(model,message) DO NOTHING",
                       (model_key, result["message_id"], result["action"], json.dumps(summary)))
            return db.execute("SELECT id FROM scans WHERE model=? AND message=?",
                              (model_key, result["message_id"])).fetchone()["id"]

    @staticmethod
    def serialize(row):
        return {**json.loads(row["summary"]), "scan_id": row["id"], "created": row["created"],
                "analyst_verdict": row["verdict"], "reviewed": row["reviewed"]}

    def get(self, scan_id):
        with closing(self.connect()) as db:
            row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            return self.serialize(row) if row else None

    def page(self, before, limit, pending):
        condition = "AND action IN ('flag','review') AND verdict IS NULL" if pending else ""
        with closing(self.connect()) as db:
            rows = db.execute(f"SELECT * FROM scans WHERE id < ? {condition} ORDER BY id DESC LIMIT ?",
                              (before, limit)).fetchall()
            return [self.serialize(row) for row in rows]

    def review(self, scan_id, verdict):
        with closing(self.connect()) as db, db:
            db.execute("UPDATE scans SET verdict=?, reviewed=CURRENT_TIMESTAMP WHERE id=? AND verdict IS NULL",
                       (verdict, scan_id))
            row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            if row and row["verdict"] != verdict:
                raise ValueError("scan already adjudicated with a different verdict")
            return self.serialize(row) if row else None

    def counts(self, *, include_channels=False):
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            rows = db.execute("SELECT action,COUNT(*) AS n FROM scans GROUP BY action").fetchall()
            pending = db.execute("SELECT COUNT(*) FROM scans WHERE action IN ('flag','review') AND verdict IS NULL").fetchone()[0]
            counts = {"by_action": {row["action"]: row["n"] for row in rows}, "awaiting_review": pending}
            if include_channels:
                counts["by_channel"] = self._channel_counts(db)
            return counts

    def channel_counts(self):
        with closing(self.connect()) as db:
            return self._channel_counts(db)

    @staticmethod
    def _channel_counts(db):
        rows = db.execute(
            "SELECT COALESCE(json_extract(summary, '$.kind'), 'email') AS ch, COUNT(*) AS n FROM scans GROUP BY ch"
        ).fetchall()
        return {row["ch"]: row["n"] for row in rows}
