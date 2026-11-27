"""
SQLite storage for investigation history.

One simple table. The full report is stored as JSON so the frontend can show
it again later and the PDF can be regenerated at any time.
"""
import json
import sqlite3
from contextlib import contextmanager

from . import config


@contextmanager
def get_conn():
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    """Create the table on first run."""
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                type        TEXT NOT NULL,          -- url | email | website
                target      TEXT NOT NULL,
                risk_score  INTEGER NOT NULL,
                risk_level  TEXT NOT NULL,
                confirmed   INTEGER NOT NULL DEFAULT 0,
                created_at  TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )


def save_investigation(report: dict) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO investigations (type, target, risk_score, risk_level, confirmed, created_at, report_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (report["type"], report["target"][:500], report["risk_score"], report["risk_level"],
             int(report["confirmed_threat"]), report["timestamp"], json.dumps(report)),
        )
        return cur.lastrowid


def _summary(row) -> dict:
    return {
        "id": row["id"], "type": row["type"], "target": row["target"],
        "risk_score": row["risk_score"], "risk_level": row["risk_level"],
        "confirmed_threat": bool(row["confirmed"]), "timestamp": row["created_at"],
    }


def get_investigation(inv_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM investigations WHERE id = ?", (inv_id,)).fetchone()
    if not row:
        return None
    report = json.loads(row["report_json"])
    report["id"] = row["id"]
    return report


def list_investigations(limit: int = 50, offset: int = 0, inv_type: str = "", level: str = "") -> list:
    sql, args = "SELECT * FROM investigations WHERE 1=1", []
    if inv_type:
        sql += " AND type = ?"
        args.append(inv_type)
    if level:
        sql += " AND risk_level = ?"
        args.append(level)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    with get_conn() as conn:
        return [_summary(r) for r in conn.execute(sql, args).fetchall()]


def delete_investigation(inv_id: int) -> bool:
    with get_conn() as conn:
        return conn.execute("DELETE FROM investigations WHERE id = ?", (inv_id,)).rowcount > 0


def get_stats() -> dict:
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN risk_level IN ('High','Critical') THEN 1 ELSE 0 END) AS high,
                   SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium,
                   SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) AS low,
                   SUM(confirmed) AS confirmed
            FROM investigations
            """
        ).fetchone()
        by_type = {r["type"]: r["n"] for r in conn.execute("SELECT type, COUNT(*) AS n FROM investigations GROUP BY type")}
    return {
        "total": row["total"] or 0, "high_risk": row["high"] or 0, "medium_risk": row["medium"] or 0,
        "low_risk": row["low"] or 0, "confirmed_threats": row["confirmed"] or 0,
        "by_type": {t: by_type.get(t, 0) for t in ("url", "email", "website")},
    }
