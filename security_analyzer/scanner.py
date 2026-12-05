"""محرّك الفحص — يجمع الاستجابة ويشغّل الفحوصات ويرجّح النتيجة.

هذه الوحدة هي قلب المشروع: تستدعيها واجهة CLI وواجهة الويب معاً،
وتعيد دائماً بنية قاموس JSON-آمنة.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

from .checks.headers import analyze_headers, compute_score

DEFAULT_TIMEOUT = 10
USER_AGENT = (
    "SecurityAnalyzer/0.1 (educational security header scanner; "
    "+https://github.com/awadalyaari/security-analyzer)"
)


class ScanError(Exception):
    """خطأ أثناء الفحص — رسالته صالحة للعرض على المستخدم."""

    def __init__(self, message: str, hint: str = ""):
        super().__init__(message)
        self.hint = hint


def _normalize_url(url: str) -> str:
    url = url.strip()
    if not url:
        raise ScanError("لم يُدخل أي عنوان.")
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ScanError(f"العنوان غير صالح: {url!r}", "اكتبه بصيغة مثل: https://example.com")
    return url


def _extract_cookies(response: requests.Response) -> list[str]:
    """يستخرج كل ترويسات Set-Cookie دون دمجها (الحفاظ على كل كوكي منفصلة)."""
    raw = getattr(response, "raw", None)
    if raw is not None:
        try:
            return list(raw.headers.getlist("Set-Cookie"))
        except AttributeError:
            pass
    return [value for key, value in response.headers.items()
            if key.lower() == "set-cookie"]


def _error_result(url: str, message: str, hint: str = "") -> dict[str, Any]:
    return {"ok": False, "url": url, "error": message, "hint": hint}


def scan(url: str, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """ينفّذ فحصاً كاملاً على عنوان ويب ويعيد النتيجة كقاموس JSON-آمن."""
    try:
        url = _normalize_url(url)
    except ScanError as exc:
        return _error_result(url, str(exc), exc.hint)

    try:
        response = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": USER_AGENT},
        )
    except requests.exceptions.SSLError as exc:
        return _error_result(
            url,
            "فشل التحقق من شهادة SSL/TLS — الاتصال غير موثوق.",
            f"التفاصيل: {str(exc)[:300]}. قد تكون الشهادة منتهية أو ملفّة (Self-signed) "
            "أو لا تطابق النطاق.",
        )
    except requests.exceptions.Timeout:
        return _error_result(url, f"انتهت المهلة بعد {timeout} ثانية دون استجابة.",
                             "جرّب رفع المهلة أو تأكد أن الموقع يعمل.")
    except requests.exceptions.TooManyRedirects:
        return _error_result(url, "سلسلة إعادة توجيه طويلة جداً (حلقة توجيه على الأرجح).")
    except requests.exceptions.ConnectionError as exc:
        return _error_result(url, "تعذّر الاتصال بالخادم.",
                             f"التفاصيل: {str(exc)[:200]}")
    except requests.exceptions.RequestException as exc:
        return _error_result(url, f"فشل الطلب: {str(exc)[:200]}")

    redirects = [
        {"url": r.url, "status": r.status_code} for r in response.history
    ]
    cookie_list = _extract_cookies(response)
    checks = analyze_headers(response.headers, cookie_list, response.url, redirects)
    score, grade, summary = compute_score(checks)

    return {
        "ok": True,
        "url": url,
        "final_url": response.url,
        "status_code": response.status_code,
        "redirects": redirects,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_ms": int(response.elapsed.total_seconds() * 1000),
        "score": score,
        "grade": grade,
        "summary": summary,
        "checks": checks,
        "headers": dict(response.headers),
    }
