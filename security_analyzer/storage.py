"""سجل عمليات المسح والمراقبة — قاعدة SQLite قياسية بلا اعتماديات إضافية.

ثلاث جداول:
  scans     — نتيجة كل فحص كاملة (JSON)
  sites     — قائمة المواقع تحت المراقبة المستمرة
  alerts    — تنبيهات التراجع المكتشفة عند إعادة فحص موقع متابَع

مكان قاعدة البيانات افتراضياً: `data/scans.db` داخل المشروع (مستثنى من Git)،
ويمكن تغييره بمتغير البيئة `SECURITY_ANALYZER_DB`.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = """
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
CREATE TABLE IF NOT EXISTS sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    interval_minutes INTEGER NOT NULL DEFAULT 60,
    added_at TEXT NOT NULL,
    last_scan_id INTEGER,
    last_score INTEGER,
    last_grade TEXT,
    last_scanned_at TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    scan_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    check_id TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ack ON alerts(acknowledged, id);
CREATE INDEX IF NOT EXISTS idx_alerts_site ON alerts(site_id);
"""

# ترتيب الحالات لتقييم التحسن والتراجع (المعلوماتية محايدة وتُستثنى)
STATUS_RANK = {"failed": 0, "warning": 1, "passed": 2}
STATUS_AR = {"passed": "ناجح", "warning": "تحذير", "failed": "فاشل", "info": "معلومة"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


# ── scans: حفظ وسرد واسترجاع ومقارنة ──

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


# ── sites: قائمة المراقبة المستمرة ──

def add_site(url: str, name: str = "", interval_minutes: int = 60) -> tuple[int, bool]:
    """يضيف موقعاً للمراقبة ويعيد (رقمه، هل أُنشئ الآن؟) — التكرار غير مضر."""
    conn = get_conn()
    try:
        existing = conn.execute("SELECT id FROM sites WHERE url = ?", (url,)).fetchone()
        if existing:
            return int(existing["id"]), False
        cur = conn.execute(
            "INSERT INTO sites (url, name, interval_minutes, added_at) VALUES (?, ?, ?, ?)",
            (url, name or url, int(interval_minutes), _now_iso()),
        )
        conn.commit()
        return int(cur.lastrowid), True
    finally:
        conn.close()


def get_site(site_id: int) -> dict[str, Any] | None:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_site_by_url(url: str) -> dict[str, Any] | None:
    """يجلب موقعاً متابَعاً بعنوانه (أو بوجهته النهائية بعد التحويل)."""
    if not url:
        return None
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM sites WHERE url = ? LIMIT 1", (url,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_sites() -> list[dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM sites ORDER BY id").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def remove_site(site_id: int) -> None:
    """يزيل موقعاً من المراقبة — تنبيهاته تُحذف تلقائياً (ON DELETE CASCADE)."""
    conn = get_conn()
    try:
        conn.execute("DELETE FROM sites WHERE id = ?", (site_id,))
        conn.commit()
    finally:
        conn.close()


# ── alerts: تنبيهات التراجع ──

def _add_alert(site_id: int, scan_id: int, kind: str, check_id: str,
               message: str) -> dict[str, Any]:
    conn = get_conn()
    try:
        cur = conn.execute(
            "INSERT INTO alerts (site_id, scan_id, kind, check_id, message, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (site_id, scan_id, kind, check_id, message, _now_iso()),
        )
        conn.commit()
        return {"id": int(cur.lastrowid), "site_id": site_id, "scan_id": scan_id,
                "kind": kind, "check_id": check_id, "message": message,
                "created_at": _now_iso(), "acknowledged": 0}
    finally:
        conn.close()


def record_monitored_scan(site: dict[str, Any], result: dict[str, Any]) -> list[dict[str, Any]]:
    """يسجل نتيجة فحص لموقع متابَع: يحدّث حالته ويولّد تنبيهات التراجع.

    يحفظ الفحص أولاً إن لم يكن محفوظاً، ثم يقارنه بآخر فحص لنفس الوجهة
    النهائية، ويعيد قائمة التنبيهات الجديدة.
    """
    scan_id = result.get("scan_id")
    if not scan_id:
        scan_id = save_scan(result)
        result["scan_id"] = scan_id
    final_url = result.get("final_url") or site["url"]

    alerts: list[dict[str, Any]] = []
    prev = previous_scan(final_url, int(scan_id))
    if prev:
        cmp_result = compare_scans(result, prev)
        for ch in cmp_result["changes"]:
            if ch["direction"] != "regressed":
                continue
            message = (
                f"تراجع فحص «{ch['title']}»: "
                f"{STATUS_AR.get(ch['old_status'], ch['old_status'])} → "
                f"{STATUS_AR.get(ch['new_status'], ch['new_status'])} "
                f"({ch['delta']:+d} نقطة)"
            )
            alerts.append(_add_alert(site["id"], int(scan_id), "regressed",
                                     ch["id"], message))

    conn = get_conn()
    try:
        conn.execute(
            "UPDATE sites SET last_scan_id = ?, last_score = ?, last_grade = ?, "
            "last_scanned_at = ? WHERE id = ?",
            (int(scan_id), result.get("score"), result.get("grade"),
             result.get("scanned_at") or _now_iso(), site["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    return alerts


def list_alerts(unacked_only: bool = False, limit: int = 100) -> list[dict[str, Any]]:
    """يسرد التنبيهات (غير المؤكدة أولاً) مع بيانات موقعها."""
    conn = get_conn()
    try:
        where = "WHERE a.acknowledged = 0" if unacked_only else ""
        rows = conn.execute(
            "SELECT a.*, s.url AS site_url, s.name AS site_name "
            "FROM alerts a JOIN sites s ON s.id = a.site_id "
            f"{where} ORDER BY a.acknowledged, a.id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def ack_alerts() -> int:
    """يؤكد (يخفي) كل التنبيهات غير المؤكدة ويعيد عددها."""
    conn = get_conn()
    try:
        cur = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def unacked_count() -> int:
    conn = get_conn()
    try:
        row = conn.execute("SELECT COUNT(*) AS n FROM alerts WHERE acknowledged = 0").fetchone()
        return int(row["n"])
    finally:
        conn.close()
