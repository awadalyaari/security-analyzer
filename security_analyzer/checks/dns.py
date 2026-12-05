"""فحوصات DNS — المرحلة الخامسة من المشروع.

يفحص توقيع النطاق بـ DNSSEC وسجلات حماية البريد (SPF و DMARC) عبر
**DNS-over-HTTPS (DoH)** بصيغة JSON — بلا اعتماديات إضافية (مكتبة requests
الموجودة أصلاً)، ويعمل حتى خلف وسطاء الشبكة.

الاستعلامات: DNSKEY للنطاق، TXT للنطاق (SPF)، TXT لـ _dmarc (DMARC)، MX.
نقطة نهاية DoH قابلة للتغيير بمتغير البيئة `SECURITY_ANALYZER_DOH`
(الافتراضي Cloudflare 1.1.1.1، وتصلح نقطة Google: https://dns.google/resolve).

عند تعذر الوصول للمحلّل تعود الفحوصات بحالة معلوماتية دون تعطيل البقية.
"""

from __future__ import annotations

import os
from typing import Any, Callable

import requests

from .base import make_check

DOH_DEFAULT = "https://cloudflare-dns.com/dns-query"
# محلّلات احتياطية تُجرّب بالترتيب إذا تعطل الأول (نفس صيغة DoH JSON)
DOH_FALLBACKS = ["https://dns.google/resolve"]
# أرقام أنواع سجلات DNS (RFC 1035 وأخرى)
RT_TXT, RT_MX, RT_DNSKEY = 16, 15, 48


class _DohClient:
    """عميل DoH JSON يجرّب المحلّلات بالترتيب ويتذكر من أجاب."""

    def __init__(self):
        primary = os.environ.get("SECURITY_ANALYZER_DOH", DOH_DEFAULT)
        self.endpoints = [primary] + DOH_FALLBACKS
        self.last_endpoint = None

    def __call__(self, name: str, rtype: str, timeout: float) -> dict[str, Any]:
        last_exc: Exception | None = None
        for endpoint in self.endpoints:
            for _attempt in range(2):  # إعادة واحدة سريعة للأخطاء العابرة
                try:
                    resp = requests.get(
                        endpoint,
                        params={"name": name, "type": rtype},
                        headers={"accept": "application/dns-json"},
                        timeout=timeout,
                    )
                    resp.raise_for_status()
                    self.last_endpoint = endpoint
                    return resp.json()
                except Exception as exc:  # شبكة/HTTP/JSON — نعيد ثم نجرب المحلّل التالي
                    last_exc = exc
        assert last_exc is not None
        raise last_exc


def _txt_values(data: dict[str, Any] | None) -> list[str]:
    """يستخرج قيم سجلات TXT من رد DoH (يزيل علامات الاقتباس ويجمع الشطر)."""
    if not data:
        return []
    values = []
    for ans in data.get("Answer") or []:
        if ans.get("type") == RT_TXT:
            values.append(str(ans.get("data", "")).strip().strip('"'))
    return values


def _has_record(data: dict[str, Any] | None, rtype: int) -> bool:
    if not data or data.get("Status") != 0:
        return False
    return any(a.get("type") == rtype for a in data.get("Answer") or [])


def analyze_dns(hostname: str, timeout: int = 10,
                doh_fetch: Callable[[str, str, float], dict[str, Any] | None] | None = None
                ) -> dict[str, Any]:
    """يفحص DNSSEC وسجلات البريد لنطاق ويعيد الفحوصات والمعلومات.

    `doh_fetch` يسمح بحقن محلّل وهمي في الاختبارات.
    """
    client = doh_fetch if doh_fetch is not None else _DohClient()
    fetch = client
    per_query = max(3.0, min(float(timeout), 6.0))
    checks: list[dict[str, Any]] = []
    primary = os.environ.get("SECURITY_ANALYZER_DOH", DOH_DEFAULT)
    info: dict[str, Any] = {"hostname": hostname, "resolver": primary}

    # ── 1) DNSSEC (medium، 15) ──
    try:
        dnskey = fetch(hostname, "DNSKEY", per_query)
    except Exception:
        dnskey = None
    if dnskey is None:
        checks.append(make_check(
            "dns_dnssec", "توقيع DNSSEC", "medium", "info", 0, 0,
            "تعذّر الوصول إلى محلّل DNS عبر HTTPS من هذه البيئة — تحقق يدوياً "
            "من التوقيع عبر أدوات مثل dig +dnssec."))
        info["dnssec"] = None
    elif _has_record(dnskey, RT_DNSKEY):
        checks.append(make_check(
            "dns_dnssec", "توقيع DNSSEC", "medium", "passed", 15, 15,
            "النطاق موقّع رقمياً بـ DNSSEC — ردود DNS محمية ضد التزوير "
            "وتسميم ذاكرة التخزين المؤقت."))
        info["dnssec"] = True
    else:
        checks.append(make_check(
            "dns_dnssec", "توقيع DNSSEC", "medium", "warning", 5, 15,
            "النطاق غير موقّع بـ DNSSEC — نظرياً يمكن للمنتصفين تزوير ردود DNS "
            "(هجمات تسميم ذاكرة التخزين المؤقت) وتوجيه الزوار لمواقع مقلدة.",
            "فعّل DNSSEC من لوحة مسجّل النطاق أو مزوّد DNS الخاص بك."))
        info["dnssec"] = False

    # ── 2) سجلات البريد SPF/DMARC (medium، 15) ──
    try:
        txt = fetch(hostname, "TXT", per_query)
    except Exception:
        txt = None
    try:
        dmarc = fetch("_dmarc." + hostname, "TXT", per_query)
    except Exception:
        dmarc = None
    try:
        mx = fetch(hostname, "MX", per_query)
    except Exception:
        mx = None

    if txt is None or dmarc is None or mx is None:
        checks.append(make_check(
            "dns_email", "سجلات البريد (SPF/DMARC)", "medium", "info", 0, 0,
            "تعذّر الاستعلام عن سجلات البريد عبر DoH من هذه البيئة."))
        info.update({"spf": None, "dmarc": None, "mx": None})
        return {"checks": checks, "info": info}
    dmarc_txt = _txt_values(dmarc)
    has_dmarc = any(v.lower().startswith("v=dmarc") for v in dmarc_txt)
    spf = any(v.lower().startswith("v=spf1") for v in _txt_values(txt))
    has_mx = _has_record(mx, RT_MX)
    info.update({"spf": spf, "dmarc": has_dmarc, "mx": has_mx})
    if isinstance(client, _DohClient) and client.last_endpoint:
        info["resolver"] = client.last_endpoint

    parts = []
    if spf:
        parts.append("SPF مضبوط")
    else:
        parts.append("لا SPF")
    if has_dmarc:
        parts.append("DMARC مضبوط")
    else:
        parts.append("لا DMARC")
    mail_note = " (النطاق يستخدم البريد فعلاً — سجلات MX موجودة)" if has_mx else ""
    summary = "؛ ".join(parts) + mail_note + "."

    if spf and has_dmarc:
        checks.append(make_check(
            "dns_email", "سجلات البريد (SPF/DMARC)", "medium", "passed", 15, 15,
            summary + " لا يمكن لمصادر غير مصرّحة إرسال بريد باسم النطاق، "
            "وسياسة DMARC تحدد التعامل مع المحاولات المنتحلة."))
    elif spf or has_dmarc:
        checks.append(make_check(
            "dns_email", "سجلات البريد (SPF/DMARC)", "medium", "warning", 8, 15,
            summary + " سجل واحد فقط يترك نصف الحماية مفقوداً — "
            "SPF يقيّد المصادر وDMARC يخبر المستلمين ماذا يفعلوا بالرسائل المخالفة.",
            "أكمل السجل الناقص: SPF مثل `v=spf1 include:_spf.example.com -all` "
            "وDMARC مثل `v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com`"))
    elif has_mx:
        checks.append(make_check(
            "dns_email", "سجلات البريد (SPF/DMARC)", "medium", "failed", 0, 15,
            summary + " النطاق يستقبل ويرسل بريداً بلا أي حماية من الانتحال — "
            "التصيّد (Phishing) باسم نطاقك ممكن الآن من أي خادم في العالم.",
            "انشر SPF وDMARC فوراً على سجلات النطاق."))
    else:
        checks.append(make_check(
            "dns_email", "سجلات البريد (SPF/DMARC)", "medium", "warning", 5, 15,
            summary + " حتى لو لم يرسل النطاق بريداً، غياب سجل SPF الصريح "
            "يسمح بانتحال عنوان بريده في التصيّد.",
            "انشر على الأقل سجلاً محافظاً: `v=spf1 -all` "
            "وDMARC بسياسة p=reject لمنع الانتحال كلياً."))

    return {"checks": checks, "info": info}
