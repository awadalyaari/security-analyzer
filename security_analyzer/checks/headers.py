"""فحص رؤوس أمان HTTP — المرحلة الأولى من المشروع.

يحلل استجابة الخادم ويقيّم وجود وجودة رؤوس الأمان الأساسية،
بأسلوب مبسّط مستوحى من Mozilla Observatory، ويعيد نتيجة منظمة
قابلة للتحويل إلى JSON (تُستخدم في CLI وواجهة الويب معاً).
"""

from __future__ import annotations

from typing import Any

# الحد الأدنى الموصى به لعمر HSTS (180 يوماً) — توصية OWASP
HSTS_MIN_MAX_AGE = 15552000
# حد مقبول جزئياً (18 أسبوعاً) — الحد الأدنى في Mozilla Observatory
HSTS_LOOSE_MAX_AGE = 10886400

REFERRER_OK = {"no-referrer", "strict-origin", "strict-origin-when-cross-origin", "same-origin"}
REFERRER_LOOSE = {"no-referrer-when-downgrade", "origin", "origin-when-cross-origin"}


def _mk(cid: str, title: str, severity: str, status: str,
        points: int, max_points: int, details: str, recommendation: str = "") -> dict[str, Any]:
    """يبني قاموس فحص موحّد الشكل."""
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


def _parse_max_age(value: str) -> int | None:
    """يستخرج قيمة max-age من توجيه HSTS."""
    for part in value.lower().split(";"):
        part = part.strip()
        if part.startswith("max-age="):
            raw = part.split("=", 1)[1].strip().strip('"')
            try:
                return int(raw)
            except ValueError:
                return None
    return None


def _check_hsts(headers: Any, is_https: bool) -> dict[str, Any]:
    hsts = headers.get("Strict-Transport-Security")
    if not is_https:
        return _mk("hsts", "بروتوكول HSTS", "high", "failed", 0, 25,
                   "الموقع لا يعمل عبر HTTPS أصلاً، لذا لا يمكن إرسال ترويسة HSTS. "
                   "كل البيانات تنتقل غير مشفّرة.",
                   "فعّل شهادة TLS صالحة وأعد التوجيه الدائم من HTTP إلى HTTPS.")
    if not hsts:
        return _mk("hsts", "بروتوكول HSTS", "high", "failed", 0, 25,
                   "لا توجد ترويسة Strict-Transport-Security، ما يتيح هجمات إزالة التشفير "
                   "(SSL Stripping) على الزوار أول مرة.",
                   "أضف: Strict-Transport-Security: max-age=31536000; includeSubDomains")
    max_age = _parse_max_age(hsts)
    extras = []
    if "includesubdomains" in hsts.lower():
        extras.append("includeSubDomains")
    if "preload" in hsts.lower():
        extras.append("preload")
    extra_note = "، مع " + " و".join(extras) if extras else ""
    if max_age is None or max_age <= 0:
        return _mk("hsts", "بروتوكول HSTS", "high", "failed", 0, 25,
                   f"ترويسة HSTS موجودة لكن قيمة max-age غير صالحة: {hsts!r}",
                   "اضبط max-age على 31536000 (سنة كاملة) على الأقل.")
    if max_age >= HSTS_MIN_MAX_AGE:
        return _mk("hsts", "بروتوكول HSTS", "high", "passed", 25, 25,
                   f"مفعّل بمدة max-age={max_age}{extra_note}.")
    if max_age >= HSTS_LOOSE_MAX_AGE:
        return _mk("hsts", "بروتوكول HSTS", "high", "warning", 10, 25,
                   f"مفعّل لكن max-age={max_age} أقل من الموصى به (15552000){extra_note}.",
                   "ارفع max-age إلى 31536000 وأضف includeSubDomains.")
    return _mk("hsts", "بروتوكول HSTS", "high", "failed", 0, 25,
               f"مفعّل لكن max-age={max_age} قصير جداً وغير آمن.",
               "اضبط max-age على 31536000 على الأقل.")


def _check_csp(headers: Any) -> dict[str, Any]:
    csp = headers.get("Content-Security-Policy")
    csp_ro = headers.get("Content-Security-Policy-Report-Only")
    if csp_ro and not csp:
        return _mk("csp", "سياسة أمان المحتوى (CSP)", "high", "warning", 10, 25,
                   "الترويسة موجودة بوضع Report-Only فقط — تُبلّغ عن الانتهاكات لكنها لا تمنعها فعلياً.",
                   "انقل السياسة إلى ترويسة Content-Security-Policy بعد اختبارها.")
    if not csp:
        return _mk("csp", "سياسة أمان المحتوى (CSP)", "high", "failed", 0, 25,
                   "لا توجد سياسة CSP، فتبقى الصفحة عرضة لهجمات XSS وحقن المحتوى الخارجي.",
                   "ابدأ بسياسة صارمة مثل: Content-Security-Policy: default-src 'self'")
    low = csp.lower()
    has_unsafe = "'unsafe-inline'" in low or "'unsafe-eval'" in low
    if has_unsafe:
        return _mk("csp", "سياسة أمان المحتوى (CSP)", "high", "warning", 15, 25,
                   "ترويسة CSP موجودة لكنها تسمح بـ unsafe-inline أو unsafe-eval، "
                   "ما يضعف حمايتها ضد XSS بشكل كبير.",
                   "استبدل الكود الداخلي بملفات خارجية وادعم nonces أو hashes بدل unsafe-inline.")
    return _mk("csp", "سياسة أمان المحتوى (CSP)", "high", "passed", 25, 25,
               "مفعّلة بسياسة تبدو صارمة (بدون unsafe-inline/unsafe-eval).")


def _check_frame_options(headers: Any) -> dict[str, Any]:
    xfo = headers.get("X-Frame-Options", "")
    csp = headers.get("Content-Security-Policy", "")
    frame_ancestors = ""
    for directive in csp.lower().split(";"):
        directive = directive.strip()
        if directive.startswith("frame-ancestors"):
            frame_ancestors = directive.split(" ", 1)[-1].strip()
    xfo_up = xfo.strip().upper()
    if xfo_up in ("DENY", "SAMEORIGIN"):
        return _mk("frame", "الحماية من التأطير (Clickjacking)", "medium", "passed", 10, 10,
                   f"X-Frame-Options: {xfo_up} — تمنع تضمين الصفحة داخل iframe خارجي.")
    if xfo_up.startswith("ALLOW-FROM"):
        return _mk("frame", "الحماية من التأطير (Clickjacking)", "medium", "warning", 5, 10,
                   "القيمة ALLOW-FROM مهجورة ولا تدعمها المتصفحات الحديثة.",
                   "استخدم DENY أو SAMEORIGIN، أو الأفضل توجيه frame-ancestors داخل CSP.")
    if frame_ancestors and frame_ancestors not in ("*", "http:", "https:"):
        return _mk("frame", "الحماية من التأطير (Clickjacking)", "medium", "passed", 10, 10,
                   f"توجيه frame-ancestors داخل CSP يوفر الحماية: {frame_ancestors}.")
    if not xfo and not frame_ancestors:
        return _mk("frame", "الحماية من التأطير (Clickjacking)", "medium", "failed", 0, 10,
                   "لا يوجد X-Frame-Options ولا frame-ancestors في CSP — "
                   "الصفحة قابلة للتأطير وهناك خطر Clickjacking.",
                   "أضف: X-Frame-Options: SAMEORIGIN")
    return _mk("frame", "الحماية من التأطير (Clickjacking)", "medium", "warning", 5, 10,
               f"قيمة غير صارمة: X-Frame-Options: {xfo!r}.",
               "استخدم DENY أو SAMEORIGIN.")


def _check_nosniff(headers: Any) -> dict[str, Any]:
    if headers.get("X-Content-Type-Options", "").strip().lower() == "nosniff":
        return _mk("nosniff", "منع تخمين نوع المحتوى", "medium", "passed", 10, 10,
                   "X-Content-Type-Options: nosniff — تمنع المتصفح من تخمين MIME للردود.")
    return _mk("nosniff", "منع تخمين نوع المحتوى", "medium", "failed", 0, 10,
               "لا توجد ترويسة X-Content-Type-Options، ما قد يسمح بتفسير ملفات مرفوعة "
               "كأنها JavaScript أو CSS (هجوم MIME Sniffing).",
               "أضف: X-Content-Type-Options: nosniff")


def _check_referrer(headers: Any) -> dict[str, Any]:
    ref = headers.get("Referrer-Policy", "").strip().lower()
    if ref in REFERRER_OK:
        return _mk("referrer", "سياسة المُحيل (Referrer)", "low", "passed", 10, 10,
                   f"Referrer-Policy: {ref} — لا تسرّب الروابط الداخلية للمواقع الخارجية.")
    if ref in REFERRER_LOOSE:
        return _mk("referrer", "سياسة المُحيل (Referrer)", "low", "warning", 5, 10,
                   f"Referrer-Policy: {ref} — أضعف من الموصى به ويسرّب جزءاً من العنوان.",
                   "استخدم strict-origin-when-cross-origin أو no-referrer.")
    if ref == "unsafe-url":
        return _mk("referrer", "سياسة المُحيل (Referrer)", "low", "failed", 0, 10,
                   "Referrer-Policy: unsafe-url — تسرّب العنوان الكامل (بما فيه التوكنات "
                   "إن وجدت) لكل موقع خارجي.",
                   "استخدم strict-origin-when-cross-origin.")
    return _mk("referrer", "سياسة المُحيل (Referrer)", "low", "warning", 5, 10,
               "لا توجد ترويسة Referrer-Policy (الافتراضي في المتصفحات الحديثة "
               "strict-origin-when-cross-origin فقط).",
               "أضف صراحةً: Referrer-Policy: strict-origin-when-cross-origin")


def _check_permissions(headers: Any) -> dict[str, Any]:
    pp = headers.get("Permissions-Policy")
    if pp:
        return _mk("permissions", "سياسة الصلاحيات (Permissions-Policy)", "low", "passed", 5, 5,
                   f"مفعّلة. القيمة: {pp[:120]}")
    return _mk("permissions", "سياسة الصلاحيات (Permissions-Policy)", "low", "warning", 2, 5,
               "لا توجد ترويسة Permissions-Policy — المتصفح يمنح الصلاحيات الحساسة "
               "(كاميرا، موقع جغرافي، مايكروفون) وفق سلوكه الافتراضي.",
               "أضف مثلاً: Permissions-Policy: camera=(), microphone=(), geolocation=()")


def _check_cookies(cookie_list: list[str], is_https: bool) -> dict[str, Any]:
    if not cookie_list:
        return _mk("cookies", "أمان الكوكيز", "medium", "passed", 15, 15,
                   "لا توجد كوكيز في هذه الاستجابة — لا شيء لتقييمه.")
    total = len(cookie_list)
    missing_secure, missing_httponly, missing_samesite = [], [], []
    for raw in cookie_list:
        name = raw.split("=", 1)[0].strip() or "(بدون اسم)"
        low = raw.lower()
        if "secure" not in low:
            missing_secure.append(name)
        if "httponly" not in low:
            missing_httponly.append(name)
        if "samesite" not in low:
            missing_samesite.append(name)
    problems = []
    status, points = "passed", 15
    if missing_secure:
        status, points = "failed", 5
        problems.append(f"بلا علم Secure: {', '.join(missing_secure)}")
        if not is_https:
            problems.append("والأخطر: الموقع نفسه لا يستخدم HTTPS")
    elif missing_httponly or missing_samesite:
        status, points = "warning", 10
        if missing_httponly:
            problems.append(f"بلا علم HttpOnly: {', '.join(missing_httponly)}")
        if missing_samesite:
            problems.append(f"بلا علم SameSite: {', '.join(missing_samesite)}")
    if not problems:
        return _mk("cookies", "أمان الكوكيز", "medium", "passed", 15, 15,
                   f"جميع الكوكيز ({total}) تحمل الأعلام الثلاثة: Secure و HttpOnly و SameSite.")
    details = f"تم فحص {total} كوكيز — " + "؛ ".join(problems) + "."
    recs = []
    if missing_secure:
        recs.append("أضف Secure لكل الكوكيز")
    if missing_httponly:
        recs.append("أضف HttpOnly لكوكيز الجلسات")
    if missing_samesite:
        recs.append("اضبط SameSite=Lax أو Strict")
    return _mk("cookies", "أمان الكوكيز", "medium", status, points, 15,
               details, "؛ ".join(recs) + ".")


def _check_info_leak(headers: Any) -> dict[str, Any]:
    server = headers.get("Server", "").strip()
    powered = headers.get("X-Powered-By", "").strip()
    leaks = []
    penalty = 0
    if server:
        if any(ch.isdigit() for ch in server):
            leaks.append(f"Server يكشف الإصدار: {server}")
            penalty -= 5
        else:
            leaks.append(f"Server يكشف نوع الخادم: {server}")
    if powered:
        leaks.append(f"X-Powered-By يكشف التقنية: {powered}")
        penalty -= 5
    if not leaks:
        return _mk("info_leak", "كشف معلومات الخادم", "info", "passed", 0, 0,
                   "الرد لا يكشف نوع الخادم أو التقنيات المستخدمة.")
    return _mk("info_leak", "كشف معلومات الخادم", "info", "warning", penalty, 0,
               "؛ ".join(leaks) + " — هذه المعلومات تساعد المهاجم على استهداف ثغرات "
               "معلومة في إصدارات محددة.",
               "أخفِ هذه الترويسات أو أزل رقم الإصدار منها.")


def _check_https(final_url: str, redirects: list[dict[str, Any]]) -> dict[str, Any]:
    scheme = final_url.split("://", 1)[0].lower()
    if scheme == "https":
        http_hops = [h for h in redirects if h["url"].startswith("http://")]
        if http_hops:
            return _mk("https", "تشفير النقل (HTTPS)", "critical", "warning", 0, 0,
                       "الوجهة النهائية HTTPS، لكن يوجد تحويل من HTTP أولاً — "
                       "أول طلب يمر غير مشفّر وقابل للاعتراض.",
                       "أصدر إعادة توجيه 301 دائمة من HTTP إلى HTTPS وأضف HSTS لاحقاً.")
        return _mk("https", "تشفير النقل (HTTPS)", "critical", "passed", 0, 0,
                   "الطلب انتقل عبر HTTPS مشفّراً.")
    return _mk("https", "تشفير النقل (HTTPS)", "critical", "failed", 0, 0,
               "الموقع يُخدم عبر HTTP غير مشفّر — كل البيانات (بما فيها كلمات المرور) "
               "تنتقل نصاً مكشوفاً وقابلة للاعتراض والتعديل.",
               "فعّل TLS (مثلاً عبر Let's Encrypt) وأعد التوجيه الدائم إلى HTTPS.")


def analyze_headers(headers: Any, cookie_list: list[str], final_url: str,
                    redirects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """يشغّل كل فحوصات المرحلة الأولى ويعيد قائمة النتائج مرتبةً بالأهمية."""
    is_https = final_url.lower().startswith("https://")
    results = [
        _check_https(final_url, redirects),
        _check_hsts(headers, is_https),
        _check_csp(headers),
        _check_nosniff(headers),
        _check_frame_options(headers),
        _check_cookies(cookie_list, is_https),
        _check_referrer(headers),
        _check_permissions(headers),
        _check_info_leak(headers),
    ]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    results.sort(key=lambda c: (order.get(c["severity"], 9), c["status"] != "failed"))
    return results


def compute_score(checks: list[dict[str, Any]]) -> tuple[int, str, dict[str, int]]:
    """يحسب الدرجة النهائية (0-100) والتقدير (A+ إلى F) وملخصاً عددياً."""
    score = sum(c["points"] for c in checks)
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
