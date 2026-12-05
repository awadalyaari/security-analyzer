"""سجل عمليات المسح — قاعدة SQLite قياسية بلا اعتماديات إضافية.

يحفظ كل فحص مع نتيجته الكاملة (JSON) ويسمح بسرد التاريخ وجلب فحص محدد
ومقارنة فحصين لنفس الهدف عبر الزمن (تحسّن / تراجع لكل فحص).

مكان قاعدة البيانات افتراضياً: `data/scans.db` داخل المشروع (مستثنى من Git)،
ويمكن تغييره بمتغير البيئة `SECURITY_ANALYZER_DB`.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    final_url TEXT NOT NULL,
    score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_final_url ON scans(final_url);
CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(scanned_at);
"""

# ترتيب الحالات لتقييم التحسن والتراجع (المعلوماتية محايدة وتُستثنى)
STATUS_RANK = {"failed": 0, "warning": 1, "passed": 2}


def _db_path() -> Path:
    env = os.environ.get("SECURITY_ANALYZER_DB")
    if env:
        return Path(env)
    return Path(__file__).resolve().parent.parent / "data" / "scans.db"


def get_conn() -> sqlite3.Connection:
    """يفتح اتصالاً جديداً ويضمن وجود المخطط (كل استدعاء مستقل)."""
    path = _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def save_scan(result: dict[str, Any]) -> int:
    """يحفظ نتيجة فحص كاملة ويعيد رقمها التسلسلي."""
    conn = get_conn()
    try:
        cur = conn.execute(
            "INSERT INTO scans (url, final_url, score, grade, scanned_at, result_json) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                result.get("url", ""),
                result.get("final_url", result.get("url", "")),
                int(result.get("score", 0)),
                result.get("grade", ""),
                result.get("scanned_at", ""),
                json.dumps(result, ensure_ascii=False),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_scans(url: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """يسرد آخر عمليات المسح (الأحدث أولاً) اختيارياً لعنوان محدد."""
    conn = get_conn()
    try:
        if url:
            rows = conn.execute(
                "SELECT id, url, final_url, score, grade, scanned_at FROM scans "
                "WHERE final_url = ? ORDER BY id DESC LIMIT ?", (url, limit)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, url, final_url, score, grade, scanned_at FROM scans "
                "ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_scan(scan_id: int) -> dict[str, Any] | None:
    """يجلب نتيجة فحص كاملة برقمه التسلسلي (مع إضافة scan_id للمرجعية)."""
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT id, result_json FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        if not row:
            return None
        data = json.loads(row["result_json"])
        data.setdefault("scan_id", row["id"])
        return data
    finally:
        conn.close()


def previous_scan(url: str, before_id: int) -> dict[str, Any] | None:
    """يجلب آخر فحص محفوظ لنفس الوجهة النهائية قبل فحص معين."""
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT id FROM scans WHERE final_url = ? AND id < ? "
            "ORDER BY id DESC LIMIT 1", (url, before_id)
        ).fetchone()
        return get_scan(row["id"]) if row else None
    finally:
        conn.close()


def compare_scans(current: dict[str, Any], previous: dict[str, Any]) -> dict[str, Any]:
    """يقارن فحصين: تغير الدرجة والتقدير وحالة كل فحص (تحسّن / تراجع)."""
    prev_map = {c["id"]: c for c in previous.get("checks", [])}
    changes = []
    for c in current.get("checks", []):
        if c["status"] == "info":
            continue
        p = prev_map.get(c["id"])
        if not p or p["status"] == "info" or p["status"] == c["status"]:
            continue
        improved = STATUS_RANK.get(c["status"], 0) > STATUS_RANK.get(p["status"], 0)
        changes.append({
            "id": c["id"],
            "title": c["title"],
            "old_status": p["status"],
            "new_status": c["status"],
            "old_points": p["points"],
            "new_points": c["points"],
            "delta": c["points"] - p["points"],
            "direction": "improved" if improved else "regressed",
        })
    # الأكثر أثراً أولاً: التراجع ثم أكبر فرق نقاط
    changes.sort(key=lambda x: (x["direction"] != "regressed", -abs(x["delta"])))
    return {
        "prev_id": previous.get("scan_id") or previous.get("id"),
        "prev_at": previous.get("scanned_at"),
        "prev_score": previous.get("score"),
        "prev_grade": previous.get("grade"),
        "score_delta": (current.get("score") or 0) - (previous.get("score") or 0),
        "grade_changed": current.get("grade") != previous.get("grade"),
        "changes": changes,
    }
