"""أدوات مشتركة لتعريف الفحوصات وحساب النتيجة النهائية.

كل الفحوصات (الرؤوس، SSL/TLS، والمستقبلية) تستخدم هذا الملف
لضمان شكل موحّد وقابلية دمج النتائج من عدة فحوصات معاً.
"""

from __future__ import annotations

from typing import Any

# ترتيب الفرز حسب الخطورة
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def make_check(cid: str, title: str, severity: str, status: str,
               points: int, max_points: int, details: str,
               recommendation: str = "") -> dict[str, Any]:
    """يبني قاموس فحص موحّد الشكل تُستخدمه كل وحدات الفحص."""
    return {
        "id": cid,
        "title": title,
        "severity": severity,          # critical | high | medium | low | info
        "status": status,              # passed | failed | warning | info
        "points": points,
        "max_points": max_points,
        "details": details,
        "recommendation": recommendation,
    }


def sort_checks(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """يرتب الفحوصات: الأشد خطورة أولاً، ثم الفاشل قبل الناجح."""
    checks.sort(key=lambda c: (SEVERITY_ORDER.get(c["severity"], 9),
                               c["status"] != "failed"))
    return checks


def compute_score(checks: list[dict[str, Any]]) -> tuple[int, str, dict[str, int]]:
    """يحسب الدرجة النهائية (0-100) والتقدير (A+ إلى F) وملخصاً عددياً.

    الدرجة = مجموع النقاط المكتسبة ÷ مجموع النقاط الممكنة × 100،
    مع استثناء الفحوصات بلا وزن (مثل فحص HTTPS الإلزامي وفحوصات المعلومات).
    هكذا تُدمج فحوصات متعددة (الرؤوس + TLS) في مقياس واحد عادل.
    """
    earned = sum(c["points"] for c in checks)
    max_total = sum(c["max_points"] for c in checks if c["max_points"] > 0)
    score = round(earned / max_total * 100) if max_total else 0
    score = max(0, min(100, score))
    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    summary = {
        "passed": sum(1 for c in checks if c["status"] == "passed"),
        "failed": sum(1 for c in checks if c["status"] == "failed"),
        "warnings": sum(1 for c in checks if c["status"] == "warning"),
    }
    return score, grade, summary
