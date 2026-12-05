#!/usr/bin/env python3
"""واجهة سطر الأوامر لمحلّل الأمان.

الاستخدام:
    python cli.py https://example.com                 # فحص كامل (يُحفظ في السجل)
    python cli.py example.com --json                  # النتيجة JSON
    python cli.py --history                           # سجل الفحوصات
    python cli.py --show 12                           # عرض فحص محفوظ
    python cli.py example.com --diff 12               # مقارنة مع فحص سابق
    python cli.py example.com --export html --out r.html
    python cli.py --add-site https://mysite.com       # إضافة موقع للمراقبة
    python cli.py --sites                             # حالة المواقع المتابعة
    python cli.py --monitor                           # فحص المواقع المستحقة الآن
    python cli.py --daemon --interval 60              # حلقة مراقبة دائمة
    python cli.py --alerts                            # تنبيهات التراجع
    python cli.py --ack-alerts                        # تأكيد كل التنبيهات
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from security_analyzer import monitor, reports, storage
from security_analyzer.scanner import DEFAULT_TIMEOUT, ScanError, normalize_url, scan

STATUS_ICON = {"passed": "✔", "failed": "✘", "warning": "!", "info": "i"}
STATUS_COLOR = {
    "passed": "\033[92m",   # أخضر
    "failed": "\033[91m",   # أحمر
    "warning": "\033[93m",  # أصفر
    "info": "\033[96m",     # سماوي
}
GRADE_COLOR = {
    "A+": "\033[92m", "A": "\033[92m",
    "B": "\033[93m", "C": "\033[93m",
    "D": "\033[91m", "F": "\033[91m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

SEVERITY_AR = {
    "critical": "حرج",
    "high": "عالٍ",
    "medium": "متوسط",
    "low": "منخفض",
    "info": "معلوماتي",
}
STATUS_AR = {"passed": "ناجح", "warning": "تحذير", "failed": "فاشل", "info": "معلومة"}


def print_report(result: dict) -> None:
    """يطبع تقريراً مقروءاً في الطرفية (يدعم العربية RTL)."""
    grade = result["grade"]
    color = GRADE_COLOR.get(grade, "")
    print()
    print(f"{BOLD}════════ تقرير فحص الأمان ════════{RESET}")
    print(f"العنوان        : {result['final_url']}")
    print(f"رمز الاستجابة  : {result['status_code']}  ({result['duration_ms']} ms)")
    print(f"وقت الفحص      : {result['scanned_at']} (UTC)")
    ssl = result.get("ssl")
    if ssl:
        cert = f"صادرة من {ssl.get('issuer') or 'غير معروفة'}"
        if ssl.get("not_after"):
            cert += f" — تنتهي في {ssl['not_after']}"
        if ssl.get("days_left") is not None:
            d = ssl["days_left"]
            cert += (f" (بعد {d} يوماً)" if d >= 0
                     else f" (منتهية منذ {abs(d)} يوماً!)")
        print(f"الشهادة        : {cert}")
    print(f"{BOLD}النتيجة        : {color}{result['score']}/100  [{grade}]{RESET}")
    s = result["summary"]
    print(f"الفحوصات       : {s['passed']} ناجح | {s['warnings']} تحذير | {s['failed']} فاشل")
    print()
    print(f"{BOLD}{'الفحص':<38} {'الخطورة':<10} {'الحالة':^8} {'نقاط':>9}{RESET}")
    print("─" * 70)
    for c in result["checks"]:
        icon = STATUS_ICON.get(c["status"], "?")
        color = STATUS_COLOR.get(c["status"], "")
        title = c["title"][:36]
        pts = f"{c['points']}/{c['max_points']}" if c["max_points"] else f"{c['points']:+d}"
        line = (
            f"{title:<38} {SEVERITY_AR.get(c['severity'], c['severity']):<10} "
            f"{color}{icon} {c['status']:^6}{RESET} {pts:>9}"
        )
        print(line)
        print(f"{DIM}   {c['details'][:150]}{RESET}")
        if c["recommendation"] and c["status"] in ("failed", "warning"):
            print(f"{DIM}   ⟳ التوصية: {c['recommendation'][:150]}{RESET}")
    print("─" * 70)


def print_history(rows: list[dict]) -> None:
    """يطبع جدول سجل عمليات المسح."""
    if not rows:
        print("\nلا توجد فحوصات محفوظة بعد — نفّذ فحصاً أولاً.")
        return
    print()
    print(f"{BOLD}════════ سجل عمليات المسح (الأحدث أولاً) ════════{RESET}")
    print(f"{'#':>4}  {'الدرجة':>6}  {'التقدير':^7}  {'العنوان':<40} الوقت (UTC)")
    print("─" * 84)
    for row in rows:
        color = GRADE_COLOR.get(row["grade"], "")
        print(f"{row['id']:>4}  {row['score']:>6}  {color}{row['grade']:^7}{RESET}  "
              f"{row['final_url'][:40]:<40} {row['scanned_at']}")
    print("─" * 84)
    print(f"{DIM}لعرض فحص محفوظ: python cli.py --show <رقم>  |  للمقارنة: python cli.py example.com --diff <رقم>{RESET}")


def print_compare(result: dict, cmp: dict, prev_id: int | None) -> None:
    """يطبع مقارنة الفحص الحالي مع فحص سابق."""
    prev_score = cmp["prev_score"]
    delta = cmp["score_delta"]
    arrow = "↗" if delta > 0 else ("↘" if delta < 0 else "→")
    color = "\033[92m" if delta > 0 else ("\033[91m" if delta < 0 else DIM)
    print()
    print(f"{BOLD}── المقارنة مع الفحص السابق "
          f"(#{prev_id} — {cmp.get('prev_at') or '?'}) ──{RESET}")
    print(f"الدرجة: {prev_score} → {result['score']}  {color}{arrow} "
          f"{'+' if delta > 0 else ''}{delta}{RESET}"
          + (f"  (التقدير تغيّر: {cmp['prev_grade']} → {result['grade']})"
             if cmp["grade_changed"] else ""))
    if not cmp["changes"]:
        print("لا تغيّر في حالة أي فحص فردي.")
        return
    for ch in cmp["changes"]:
        if ch["direction"] == "improved":
            mark, mcolor = "✔ تحسّن", "\033[92m"
        else:
            mark, mcolor = "✘ تراجع", "\033[91m"
        print(f"  {mcolor}{mark}{RESET}: {ch['title']} — "
              f"{STATUS_AR.get(ch['old_status'])} → {STATUS_AR.get(ch['new_status'])} "
              f"({ch['new_points'] - ch['old_points']:+d} نقطة)")


def print_sites(rows: list[dict]) -> None:
    """يطبع قائمة المواقع المتابعة وحالتها."""
    if not rows:
        print("\nلا توجد مواقع تحت المراقبة — أضف واحداً: python cli.py --add-site https://example.com")
        return
    print()
    print(f"{BOLD}════════ المواقع تحت المراقبة المستمرة ════════{RESET}")
    print(f"{'#':>4}  {'الدرجة':>6}  {'التقدير':^7}  {'الحالة':<16} آخر فحص (UTC)      العنوان")
    print("─" * 100)
    for s in rows:
        color = GRADE_COLOR.get(s["last_grade"] or "", DIM)
        last_score = s["last_score"] if s["last_score"] is not None else "—"
        last_grade = s["last_grade"] or "—"
        if monitor.is_due(s):
            state, scolor = "مستحق الآن", "\033[93m"
        else:
            state, scolor = f"بعد {monitor.minutes_until_due(s)} دقيقة", "\033[92m"
        print(f"{s['id']:>4}  {last_score:>6}  {color}{last_grade:^7}{RESET}  "
              f"{scolor}{state:<16}{RESET} {s['last_scanned_at'] or '—':<19} {s['url'][:38]}")
    print("─" * 100)
    unacked = storage.unacked_count()
    note = f"🔔 تنبيهات تراجع غير مؤكدة: {unacked}" if unacked else "لا تنبيهات تراجع معلّقة"
    print(f"{DIM}{note} — العرض: python cli.py --alerts | الفحص الآن: python cli.py --monitor{RESET}")


def print_alerts(rows: list[dict]) -> None:
    """يطبع تنبيهات التراجع."""
    if not rows:
        print("\nلا توجد تنبيهات — كل المواقع المتابعة مستقرة ✔")
        return
    print()
    print(f"{BOLD}════════ تنبيهات التراجع ════════{RESET}")
    for a in rows:
        flag = "🔔" if not a["acknowledged"] else "·"
        print(f"{flag} #{a['id']} [{a['site_url']}]  {a['message']}")
        print(f"    {DIM}وقت الاكتشاف: {a['created_at']} (UTC) — فحص #{a['scan_id']}{RESET}")
    print("─" * 84)
    print(f"{DIM}لتأكيد/إخفاء كل التنبيهات: python cli.py --ack-alerts{RESET}")


def do_export(result: dict, fmt: str, out: str | None, scan_id: int | None) -> int:
    """يصدّر نتيجة الفحص إلى ملف html أو json ويعيد 0 عند النجاح."""
    scan_id = scan_id or result.get("scan_id")
    if out is None:
        out = f"scan-{scan_id or 'latest'}.{fmt}"
    if fmt == "json":
        content = reports.to_json(result)
    elif fmt == "html":
        content = reports.to_html(result)
    else:
        print(f"صيغة غير مدعومة: {fmt}", file=sys.stderr)
        return 2
    try:
        with open(out, "w", encoding="utf-8") as f:
            f.write(content)
    except OSError as exc:
        print(f"تعذّر كتابة الملف {out}: {exc}", file=sys.stderr)
        return 2
    print(f"\n✔ تم التصدير: {out}")
    return 0


def _sync_monitored_site(result: dict, scan_id: int | None) -> None:
    """إن كان العنوان المفحوص موقعاً متابَعاً، يحدّث سجل المراقبة ويولّد التنبيهات."""
    if not scan_id:
        return
    try:
        site = (storage.get_site_by_url(result.get("final_url", ""))
                or storage.get_site_by_url(result.get("url", "")))
        if site:
            storage.record_monitored_scan(site, result)
    except Exception:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="security-analyzer",
        description="فحص أمان مواقع الويب: الرؤوس، SSL/TLS، الملفات المكشوفة، "
                    "المحتوى، DNS، سجل ومقارنات، ومراقبة مستمرة.",
    )
    parser.add_argument("url", nargs="?", help="العنوان المطلوب فحصه، مثل: https://example.com")
    parser.add_argument("--json", action="store_true", help="إخراج النتيجة بصيغة JSON")
    parser.add_argument("--timeout", type=int, default=10, help="مهلة الطلب بالثواني (افتراضي 10)")
    parser.add_argument("--no-save", action="store_true", help="عدم حفظ هذا الفحص في السجل")
    parser.add_argument("--history", nargs="?", const="*", default=None, metavar="URL",
                        help="عرض سجل الفحوصات (اختيارياً لعنوان محدد)")
    parser.add_argument("--show", type=int, metavar="ID", help="عرض فحص محفوظ برقمه")
    parser.add_argument("--diff", type=int, metavar="ID",
                        help="مقارنة الفحص الحالي مع فحص محفوظ برقمه")
    parser.add_argument("--export", choices=["html", "json"], metavar="FMT",
                        help="تصدير نتيجة الفحص الحالي إلى ملف")
    parser.add_argument("--out", metavar="PATH", help="مسار ملف التصدير (اختياري)")
    parser.add_argument("--add-site", metavar="URL", help="إضافة موقع إلى قائمة المراقبة المستمرة")
    parser.add_argument("--sites", action="store_true", help="عرض قائمة المواقع المتابعة وحالتها")
    parser.add_argument("--remove-site", type=int, metavar="ID", help="إزالة موقع من المراقبة")
    parser.add_argument("--monitor", action="store_true",
                        help="فحص كل المواقع المستحقة الآن (مرة واحدة — مناسب لـ cron)")
    parser.add_argument("--daemon", action="store_true",
                        help="حلقة مراقبة مستمرة تعمل إلى حين الإيقاف بـ Ctrl+C")
    parser.add_argument("--interval", type=int, metavar="MIN",
                        help="فاصل المراقبة بالدقائق (افتراضي 60 — يُستخدم مع --add-site و --daemon)")
    parser.add_argument("--alerts", action="store_true", help="عرض تنبيهات التراجع")
    parser.add_argument("--ack-alerts", action="store_true", help="تأكيد/إخفاء كل التنبيهات غير المؤكدة")
    args = parser.parse_args()

    interval = args.interval or monitor.DEFAULT_INTERVAL_MIN

    # ── أوضاع العرض والإدارة ──
    if args.history is not None:
        print_history(storage.list_scans(url=None if args.history == "*" else args.history))
        return 0
    if args.show is not None:
        stored = storage.get_scan(args.show)
        if not stored:
            print(f"لا يوجد فحص برقم #{args.show}", file=sys.stderr)
            return 2
        print_report(stored)
        return 0
    if args.add_site:
        try:
            url = normalize_url(args.add_site)
        except ScanError as exc:
            print(f"✘ {exc}", file=sys.stderr)
            return 2
        site_id, created = storage.add_site(url, interval_minutes=interval)
        verb = "أُضيف" if created else "موجود مسبقاً"
        print(f"✔ الموقع {verb} للمراقبة برقم #{site_id} — فحص كل {interval} دقيقة")
        print(f"{DIM}الفحص الفوري الآن: python cli.py --monitor  |  القائمة: python cli.py --sites{RESET}")
        return 0
    if args.sites:
        print_sites(storage.list_sites())
        return 0
    if args.remove_site is not None:
        site = storage.get_site(args.remove_site)
        if not site:
            print(f"لا يوجد موقع برقم #{args.remove_site}", file=sys.stderr)
            return 2
        storage.remove_site(args.remove_site)
        print(f"✔ أُزيل الموقع #{args.remove_site} ({site['url']}) من المراقبة وتنبيهاته")
        return 0
    if args.monitor:
        out = monitor.run_due_checks(timeout=args.timeout)
        if not out["ran"]:
            print("لا مواقع مستحقة للفحص الآن — كلها ضمن فاصلها الزمني ✔")
            return 0
        for entry in out["ran"]:
            if "error" in entry:
                print(f"✘ {entry['url']}: {entry['error']}")
            else:
                color = GRADE_COLOR.get(entry.get("grade") or "", "")
                print(f"✔ {entry['url']}: {entry.get('score')}/100 {color}[{entry.get('grade')}]{RESET}"
                      + (f" — 🔔 {entry['alerts']} تنبيه تراجع" if entry.get("alerts") else ""))
        print(f"{DIM}تنبيهات معلّقة: {storage.unacked_count()} (العرض: python cli.py --alerts){RESET}")
        return 0
    if args.daemon:
        print(f"🔁 حلقة المراقبة تعمل — فحص كل {interval} دقيقة (Ctrl+C للإيقاف)")
        try:
            while True:
                out = monitor.run_due_checks(timeout=args.timeout)
                stamp = time.strftime("%H:%M:%S")
                if out["ran"]:
                    print(f"[{stamp}] فُحص {len(out['ran'])} موقعاً — "
                          f"تنبيهات جديدة: {len(out['alerts'])}")
                else:
                    print(f"[{stamp}] لا مواقع مستحقة الآن")
                time.sleep(interval * 60)
        except KeyboardInterrupt:
            print("\nأُوقفت حلقة المراقبة.")
            return 0
    if args.alerts:
        print_alerts(storage.list_alerts())
        return 0
    if args.ack_alerts:
        n = storage.ack_alerts()
        print(f"✔ حُقّقت/أُخفيت {n} تنبيهاً")
        return 0
    if not args.url:
        parser.error("أدخل عنواناً للفحص، أو استخدم --history / --sites / --monitor")

    # ── الفحص المباشر ──
    result = scan(args.url, timeout=args.timeout)

    if not result.get("ok"):
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"\n\033[91m✘ فشل الفحص: {result['error']}\033[0m", file=sys.stderr)
            if result.get("hint"):
                print(f"  {result['hint']}", file=sys.stderr)
            ssl = result.get("ssl")
            if ssl and (ssl.get("issuer") or ssl.get("not_after")):
                print(f"  الشهادة المعلنة: صادرة من {ssl.get('issuer') or 'غير معروفة'}"
                      + (f" — تنتهي في {ssl['not_after']}" if ssl.get("not_after") else ""),
                      file=sys.stderr)
        return 2

    # ── الحفظ في السجل (افتراضياً) + مزامنة المراقبة إن كان موقعاً متابَعاً ──
    scan_id = None
    if not args.no_save:
        try:
            scan_id = storage.save_scan(result)
            result["scan_id"] = scan_id
            _sync_monitored_site(result, scan_id)
        except Exception as exc:
            print(f"{DIM}تنبيه: تعذّر الحفظ في السجل: {exc}{RESET}", file=sys.stderr)

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_report(result)
        if scan_id:
            print(f"{DIM}حُفظ في السجل برقم #{scan_id}{RESET}")
        if args.diff is not None:
            stored = storage.get_scan(args.diff)
            if not stored:
                print(f"لا يوجد فحص برقم #{args.diff} للمقارنة", file=sys.stderr)
            else:
                print_compare(result, storage.compare_scans(result, stored), args.diff)

    if args.export:
        return do_export(result, args.export, args.out, scan_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
