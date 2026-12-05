"""المراقبة المستمرة — فحص المواقع المتابَعة دورياً وكشف التراجع.

`run_due_checks` يفحص كل موقع مضى عليه فاصلُه الزمني، ويحفظ النتيجة،
ويولّد تنبيهات التراجع عبر storage.record_monitored_scan.
يمكن تشغيله مرة واحدة (CLI أو مجدول خارجي مثل cron) أو في حلقة دائمة
(`cli.py --daemon`) — بلا أي خادم خلفي أو اعتماديات جدولة.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from . import storage
from .scanner import scan

DEFAULT_INTERVAL_MIN = 60


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def is_due(site: dict[str, Any], now: datetime | None = None) -> bool:
    """هل فات فاصل المراقبة لهذا الموقع؟ (بلا فحص سابق = مستحق فوراً)"""
    now = now or datetime.now(timezone.utc)
    last = _parse_dt(site.get("last_scanned_at"))
    if last is None:
        return True
    interval = int(site.get("interval_minutes") or DEFAULT_INTERVAL_MIN)
    return (now - last) >= timedelta(minutes=interval)


def minutes_until_due(site: dict[str, Any], now: datetime | None = None) -> int:
    """كم دقيقة متبقية حتى استحقاق الفحص القادم (0 إن كان مستحقاً)."""
    now = now or datetime.now(timezone.utc)
    last = _parse_dt(site.get("last_scanned_at"))
    if last is None:
        return 0
    interval = int(site.get("interval_minutes") or DEFAULT_INTERVAL_MIN)
    remaining = (last + timedelta(minutes=interval)) - now
    return max(0, int(remaining.total_seconds() // 60))


def run_due_checks(timeout: int = 10,
                   scan_fn: Callable[..., dict[str, Any]] | None = None,
                   now: datetime | None = None) -> dict[str, Any]:
    """يفحص كل المواقع المستحقة الآن ويعيد ملخصاً + التنبيهات المكتشفة.

    `scan_fn` يسمح بحقن دالة فحص وهمية في الاختبارات.
    """
    scan_fn = scan_fn or scan
    ran: list[dict[str, Any]] = []
    alerts_all: list[dict[str, Any]] = []

    for site in storage.list_sites():
        if not is_due(site, now):
            continue
        entry: dict[str, Any] = {"site_id": site["id"], "url": site["url"]}
        try:
            result = scan_fn(site["url"], timeout=timeout)
        except Exception as exc:
            entry["error"] = str(exc)[:200]
            ran.append(entry)
            continue
        if result.get("ok"):
            new_alerts = storage.record_monitored_scan(site, result)
            entry.update({
                "scan_id": result.get("scan_id"),
                "score": result.get("score"),
                "grade": result.get("grade"),
                "alerts": len(new_alerts),
            })
            alerts_all.extend(new_alerts)
        else:
            entry["error"] = result.get("error", "فشل الفحص")
        ran.append(entry)

    return {
        "ran": ran,
        "alerts": alerts_all,
        "checked_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
    }
