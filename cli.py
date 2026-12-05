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


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="security-analyzer",
        description="فحص رؤوس أمان HTTP لموقع ويب (المرحلة الأولى من المشروع).",
    )
    parser.add_argument("url", help="العنوان المطلوب فحصه، مثل: https://example.com")
    parser.add_argument("--json", action="store_true", help="إخراج النتيجة بصيغة JSON")
    parser.add_argument("--timeout", type=int, default=10, help="مهلة الطلب بالثواني (افتراضي 10)")
    args = parser.parse_args()

    result = scan(args.url, timeout=args.timeout)

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result.get("ok") else 2

    if not result.get("ok"):
        print(f"\n\033[91m✘ فشل الفحص: {result['error']}\033[0m", file=sys.stderr)
        if result.get("hint"):
            print(f"  {result['hint']}", file=sys.stderr)
        return 2

    print_report(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
