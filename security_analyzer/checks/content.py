"""فحوصات المحتوى — المرحلة الخامسة من المشروع.

يحلل HTML الصفحة النهائية بحثاً عن:
  1. المحتوى المختلط (Mixed Content) — موارد http:// داخل صفحة https
     (النشِط: سكربتات وCSS وإطارات — تمنعه المتصفحات، والسلبي: صور وصوت/صورة)
  2. النماذج غير الآمنة — نماذج تُرسل بياناتها (ككلمات المرور) إلى http://
  3. الروابط الداخلية النازلة — روابط لنفس الموقع عبر http:// بدل https

الفحص بتحليل نصي خفيف (تعبيرات منتظمة) بلا مكتبات HTML إضافية،
ولا ينفذ أي طلب جديد — يعمل على نص الصفحة التي جُلبت أصلاً.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from .base import make_check

# الموارد النشِطة: تنفيذها داخل صفحة HTTPS يعد ثغرة يحجبها المتصفح
ACTIVE_PATTERNS = [
    re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"'](http://[^\"']+)[\"']", re.I | re.S),
    re.compile(r"<link\b[^>]*\bhref\s*=\s*[\"'](http://[^\"']+)[\"']", re.I | re.S),
    re.compile(r"<iframe\b[^>]*\bsrc\s*=\s*[\"'](http://[^\"']+)[\"']", re.I | re.S),
    re.compile(r"<object\b[^>]*\bdata\s*=\s*[\"'](http://[^\"']+)[\"']", re.I | re.S),
    re.compile(r"<source\b[^>]*\bsrc\s*=\s*[\"'](http://[^\"']+)[\"']", re.I | re.S),
]
# الموارد السلبية: تحذير فقط (صور/فيديو/صوت)
PASSIVE_PATTERNS = [
    re.compile(r"<img\b[^>]*\bsrc\s*=\s*[\"'](http://[^\"']+)[\"']", re.I | re.S),
    re.compile(r"<video\b[^>]*\bsrc\s*=\s*[\"'](http://[^\"']+)[\"']", re.I | re.S),
    re.compile(r"<audio\b[^>]*\bsrc\s*=\s*[\"'](http://[^\"']+)[\"']", re.I | re.S),
]
FORM_TAG = re.compile(r"<form\b[^>]*>", re.I | re.S)
ACTION_ATTR = re.compile(r"\baction\s*=\s*[\"']([^\"']*)[\"']", re.I)
ANCHOR_HREF = re.compile(r"<a\b[^>]*\bhref\s*=\s*[\"'](http://[^\"']+)[\"']", re.I | re.S)

SHOW_LIMIT = 5  # أقصى عدد أمثلة نعرضها في التفاصيل


def _collect(patterns: list[re.Pattern], html: str) -> list[str]:
    found: list[str] = []
    for pat in patterns:
        for match in pat.finditer(html):
            found.append(match.group(1))
    # إزالة التكرار مع حفظ الترتيب
    return list(dict.fromkeys(found))


def _form_actions_on_http(html: str) -> list[str]:
    """يستخرج actions النماذج التي ترسل إلى http:// صراحة."""
    bad = []
    for tag in FORM_TAG.finditer(html):
        action = ACTION_ATTR.search(tag.group(0))
        if action and action.group(1).strip().lower().startswith("http://"):
            bad.append(action.group(1).strip())
    return list(dict.fromkeys(bad))


def analyze_content(html: str, final_url: str) -> dict[str, Any]:
    """يفحص نص HTML الصفحة النهائية ويعيد الفحوصات والمعلومات."""
    parsed = urlparse(final_url)
    if parsed.scheme != "https":
        # فحوص المحتوى المختلط منطقها قائم على HTTPS — على HTTP الخطر الجذري غياب التشفير
        return {"checks": [make_check(
            "content_mixed", "محتوى الصفحة", "info", "info", 0, 0,
            "الصفحة تُخدم عبر HTTP — فحوص المحتوى المختلط والنماذج تخص صفحات HTTPS؛ "
            "والخطر الجذري هنا هو غياب التشفير أصلاً (انظر فحص HTTPS).")],
            "info": {"https": False}}

    host = (parsed.hostname or "").lower()
    active = _collect(ACTIVE_PATTERNS, html)
    passive = [u for u in _collect(PASSIVE_PATTERNS, html) if u not in set(active)]
    forms = _form_actions_on_http(html)
    links = [u for u in _collect([ANCHOR_HREF], html)
             if urlparse(u).netloc.lower() == host]
    checks: list[dict[str, Any]] = []

    # ── 1) المحتوى المختلط (high، 20) ──
    def _examples(items: list[str]) -> str:
        shown = " و".join(f"`{u}`" for u in items[:SHOW_LIMIT])
        more = f" و{len(items) - SHOW_LIMIT} أخرى" if len(items) > SHOW_LIMIT else ""
        return f"{shown}{more}"

    if active:
        checks.append(make_check(
            "content_mixed", "المحتوى المختلط (Mixed Content)", "high", "failed", 0, 20,
            f"صفحة HTTPS تُحمّل {len(active)} مورداً نشِطاً عبر HTTP غير مشفّر "
            f"({_examples(active)}) — هذه الموارد قابلة للاعتراض والاستبدال أثناء النقل، "
            "والمتصفحات الحديثة تحجبها فيتعطل جزء من الموقع.",
            "غيّر كل مراجع الموارد إلى https:// أو اجعلها نسبية أو بمخطط مرن "
            "(protocol-relative) بعد التأكد من دعم HTTPS في كل المصادر."))
    elif passive:
        checks.append(make_check(
            "content_mixed", "المحتوى المختلط (Mixed Content)", "high", "warning", 10, 20,
            f"لا موارد نشِطة غير مشفّرة، لكن توجد {len(passive)} مورداً سلبياً عبر "
            f"HTTP ({_examples(passive)}) — تظهر للمتصفحات كتحذير «غير آمن جزئياً» "
            "وتسرّب عناوين ما يشاهده الزائر.",
            "حدّث مراجع الصور والوسائط إلى https:// أيضاً لإزالة التحذير."))
    else:
        checks.append(make_check(
            "content_mixed", "المحتوى المختلط (Mixed Content)", "high", "passed", 20, 20,
            "لا يوجد أي مورد http:// داخل صفحة HTTPS — المحتوى مشفّر بالكامل."))

    # ── 2) أمان النماذج (high، 15) ──
    if forms:
        checks.append(make_check(
            "content_forms", "أمان النماذج", "high", "failed", 0, 15,
            f"توجد {len(forms)} نموذجاً ترسل بياناتها عبر HTTP غير مشفّر "
            f"({_examples(forms)}) — أي بيانات فيها (حتى كلمات المرور) تنتقل مكشوفة.",
            "وجّه النماذج إلى https:// نفس الموقع أو خدمة خارجية مشفّرة."))
    else:
        checks.append(make_check(
            "content_forms", "أمان النماذج", "high", "passed", 15, 15,
            "كل النماذج ترسل عبر HTTPS (أو بلا action صريح فترسل للصفحة المشفّرة نفسها)."))

    # ── 3) روابط داخلية نازلة إلى HTTP (low، 10) ──
    if len(links) > 3:
        checks.append(make_check(
            "content_links", "الروابط الداخلية النازلة", "low", "failed", 0, 10,
            f"توجد {len(links)} رابطاً داخلياً يشير إلى http:// بدل https:// "
            f"({_examples(links)}) — تُخرج الزائر من البيئة المشفّرة وتعرضه "
            "لإعادة التوجيه القابلة للاعتراض.",
            "استبدلها بروابط https:// أو نسبية (/path)."))
    elif links:
        checks.append(make_check(
            "content_links", "الروابط الداخلية النازلة", "low", "warning", 5, 10,
            f"توجد {len(links)} روابط داخلية نازلة إلى http://: {_examples(links)}.",
            "استبدلها بروابط https:// أو نسبية."))
    else:
        checks.append(make_check(
            "content_links", "الروابط الداخلية النازلة", "low", "passed", 10, 10,
            "لا روابط داخلية نازلة إلى http:// في الصفحة."))

    info = {
        "https": True,
        "mixed_active": len(active),
        "mixed_passive": len(passive),
        "insecure_forms": len(forms),
        "insecure_links": len(links),
    }
    return {"checks": checks, "info": info}
