#!/usr/bin/env python3
"""واجهة سطر الأوامر لمحلّل الأمان.

الاستخدام:
    python cli.py https://example.com
    python cli.py example.com --json
    python cli.py example.com --timeout 15
"""

from __future__ import annotations

import argparse
import json
import sys

from security_analyzer import reports, storage
from security_analyzer.scanner import scan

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


STATUS_AR = {"passed": "ناجح", "warning": "تحذير", "failed": "فاشل", "info": "معلومة"}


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


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="security-analyzer",
        description="فحص أمان مواقع الويب: الرؤوس، SSL/TLS، الملفات المكشوفة، سجل ومقارنات.",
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
    args = parser.parse_args()

    # ── أوضاع العرض: السجل أو فحص محفوظ ──
    if args.history is not None:
        rows = storage.list_scans(url=None if args.history == "*" else args.history)
        print_history(rows)
        return 0
    if args.show is not None:
        stored = storage.get_scan(args.show)
        if not stored:
            print(f"لا يوجد فحص برقم #{args.show}", file=sys.stderr)
            return 2
        print_report(stored)
        return 0
    if not args.url:
        parser.error("أدخل عنواناً للفحص، أو استخدم --history / --show")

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

    # ── الحفظ في السجل (افتراضياً) ──
    scan_id = None
    if not args.no_save:
        try:
            scan_id = storage.save_scan(result)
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
