
import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone

# Store the database in the project root's instance folder.
BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "instance"
DATABASE_PATH = DATABASE_DIR / "scamshield.db"


def get_connection():
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def init_db():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                detected_keywords TEXT,
                suspicious_urls TEXT,
                created_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_analyses_created
            ON analyses(created_at)
        """)


def save_analysis(result):
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO analyses (
                message,
                risk_score,
                risk_level,
                detected_keywords,
                suspicious_urls,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            result["message"],
            result["risk_score"],
            result["risk_level"],
            json.dumps(result["detected_keywords"]),
            json.dumps(result["suspicious_urls"]),
            datetime.now(timezone.utc).isoformat()
        ))

        return cursor.lastrowid


def get_history(limit=20):
    limit = max(1, min(int(limit), 100))

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM analyses
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    history = []

    for row in rows:
        item = dict(row)

        item["detected_keywords"] = json.loads(
            item["detected_keywords"]
        )

        item["suspicious_urls"] = json.loads(
            item["suspicious_urls"]
        )

        history.append(item)

    return history


def get_stats():
    with get_connection() as connection:
        total = connection.execute("""
            SELECT COUNT(*) FROM analyses
        """).fetchone()[0]

        high = connection.execute("""
            SELECT COUNT(*) FROM analyses
            WHERE risk_level = 'HIGH'
        """).fetchone()[0]

        medium = connection.execute("""
            SELECT COUNT(*) FROM analyses
            WHERE risk_level = 'MEDIUM'
        """).fetchone()[0]

        low = connection.execute("""
            SELECT COUNT(*) FROM analyses
            WHERE risk_level = 'LOW'
        """).fetchone()[0]

    return {
        "total_analyses": total,
        "high_risk": high,
        "medium_risk": medium,
        "low_risk": low
    }
