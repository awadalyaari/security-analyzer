"""فحص SSL/TLS — المرحلة الثانية من المشروع.

يحلل شهادة الموقع وبروتوكولات TLS عبر اتصالات مستقلة فعلية،
باستخدام مكتبة ssl القياسية فقط (بلا اعتماديات إضافية).

الفحوصات:
  1. الثقة والمطابقة  (critical، 25 نقطة): مصافحة موثوقة كاملة — سلسلة صحيحة + مطابقة النطاق
  2. صلاحية الشهادة    (medium، 10 نقاط): تاريخ الانتهاء والوقت المتبقي
  3. البروتوكولات      (high، 20 نقطة): رفض TLS 1.0/1.1 الضعيفة ودعم TLS 1.2/1.3
  4. قوة الخوارزمية    (medium، 10 نقاط): الخوارزمية المتفاوض عليها مع TLS 1.2
"""

from __future__ import annotations

import os
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from typing import Any

from .base import make_check

# البروتوكولات القديمة الضعيفة التي يجب ألا يقبلها الخادم
WEAK_PROTOCOLS = [
    (ssl.TLSVersion.TLSv1, "TLS 1.0"),
    (ssl.TLSVersion.TLSv1_1, "TLS 1.1"),
]
# أنماط الخوارزميات الضعيفة في اسم الخوارزمية المتفاوض عليها
WEAK_CIPHER_PATTERNS = ("RC4", "3DES", "DES-CBC", "NULL", "EXP-", "SEED", "IDEA")
# مهلة كل اتصال TLS مستقل (أقصر من مهلة الطلب الرئيسي حتى لا يطول الفحص)
PROBE_TIMEOUT_CAP = 8


def _handshake(host: str, port: int, timeout: float, verified: bool = False,
               exact_version: ssl.TLSVersion | None = None,
               seclevel0: bool = False) -> tuple[dict[str, Any] | None, Exception | None]:
    """ينفّذ مصافحة TLS واحدة ويعيد (بيانات، خطأ).

    verified=True  → تحقق كامل من الثقة والمطابقة (كما يفعل المتصفح).
    verified=False → بدون تحقق (لجمع بيانات الشهادة والبروتوكولات حتى عند فشل الثقة).
    exact_version  → إجبار إصدار TLS واحد بعينه (لاختبار دعم الإصدارات).
    seclevel0      → تخفيض مستوى أمان OpenSSL لاختبار البروتوكولات القديمة
                     (بعض البِناءات الحديثة ترفض TLS 1.0/1.1 من جهة العميل أصلاً).
    """
    if verified:
        # create_default_context يحمّل شهادات جهات الاعتماد من النظام ويفعّل فحص المضيف
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if exact_version is not None:
        ctx.minimum_version = exact_version
        ctx.maximum_version = exact_version
    if seclevel0:
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    data: dict[str, Any] = {}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with ctx.wrap_socket(sock, server_hostname=host) as ts:
                data["cipher"] = ts.cipher()
                data["version"] = ts.version()
                data["peercert"] = ts.getpeercert()
                data["der"] = ts.getpeercert(binary_form=True)
                return data, None
    except Exception as exc:  # يشمل SSLError و socket.timeout و ConnectionError
        return None, exc


def _decode_cert(der: bytes | None) -> dict[str, Any] | None:
    """يفكّ شهادة DER إلى حقول مقروءة عبر المكتبة القياسية."""
    if not der:
        return None
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(path)
    except Exception:
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _cn(name: Any) -> str:
    """يستخرج الـ commonName من بنية الاسم (subject/issuer)."""
    try:
        for rdn in name or ():
            for key, value in rdn:
                if key == "commonName":
                    return value
    except (TypeError, ValueError):
        pass
    return ""


def _parse_not_after(raw: str | None) -> datetime | None:
    """يحلل تاريخ الانتهاء بصيغة OpenSSL مثل 'Dec  5 12:00:00 2026 GMT'."""
    if not raw:
        return None
    try:
        dt = datetime.strptime(raw.strip(), "%b %d %H:%M:%S %Y %Z")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _classify_ssl_error(exc: Exception) -> str:
    """يترجم خطأ المصافحة الموثوقة إلى سبب بشري واضح بالعربية."""
    text = str(exc)
    if "certificate has expired" in text:
        return "انتهت صلاحية الشهادة."
    if "not yet valid" in text:
        return "الشهادة لم تبدأ صلاحيتها بعد (تاريخها المستقبلي)."
    if "hostname mismatch" in text or "doesn't match" in text or "mismatch" in text:
        return "الشهادة لا تطابق اسم النطاق المطلوب (خطر انتحال النطاق)."
    if "self signed certificate" in text or "self-signed" in text:
        return "شهادة موقّعة ذاتياً (Self-signed) غير صادرة عن جهة اعتماد موثوقة."
    if "unable to get local issuer certificate" in text:
        return "سلسلة الشهادات غير مكتملة (الخادم لا يرسل الشهادات الوسيطة) أو جهة الاعتماد غير موثوقة."
    if "CERTIFICATE_VERIFY_FAILED" in text:
        return "تعذّر التحقق من الثقة في الشهادة."
    if "connection has been closed" in text or "eof" in text.lower():
        return "أُغلق الاتصال أثناء المصافحة من جهة الخادم أو وسيط الشبكة (جدار حماية أو مانع)."
    return "فشل المصافحة الموثوقة مع الخادم."


def analyze_tls(host: str, port: int = 443, timeout: int = 10) -> dict[str, Any]:
    """يشغّل كل فحوصات SSL/TLS على مضيف:منفذ ويعيد الفحوصات + ملخص الشهادة."""
    probe_timeout = max(3, min(timeout, PROBE_TIMEOUT_CAP))
    info: dict[str, Any] = {"host": host, "port": port}
    checks: list[dict[str, Any]] = []

    # ── 1) المصافحة الموثوقة (مثل المتصفح تماماً) ──
    vdata, verr = _handshake(host, port, probe_timeout, verified=True)
    verified = vdata is not None
    info["verified"] = verified

    # ── مصافحة TLS 1.2 غير موثوقة: لجمع الشهادة والخوارزمية ودعم الإصدار ──
    udata, _uerr = _handshake(host, port, probe_timeout, verified=False,
                              exact_version=ssl.TLSVersion.TLSv1_2)
    tls12_ok = udata is not None
    cipher12 = (udata or {}).get("cipher")

    # ── بيانات الشهادة: من المصافحة الموثوقة أو المفكوكة عند الفشل ──
    peercert = (vdata or {}).get("peercert") or {}
    decoded = peercert or _decode_cert((udata or {}).get("der"))
    issuer = _cn(peercert.get("issuer")) or _cn((decoded or {}).get("issuer"))
    subject = _cn(peercert.get("subject")) or _cn((decoded or {}).get("subject"))
    not_after_raw = peercert.get("notAfter") or (decoded or {}).get("notAfter")
    not_after_dt = _parse_not_after(not_after_raw)
    now = datetime.now(timezone.utc)
    days_left = (not_after_dt - now).days if not_after_dt else None

    info["issuer"] = issuer
    info["subject"] = subject
    info["not_after"] = not_after_raw
    info["days_left"] = days_left

    # ── فحص الثقة والمطابقة (25 نقطة، حرج) ──
    if verified:
        checks.append(make_check(
            "ssl_trust", "ثقة الشهادة والمطابقة", "critical", "passed", 25, 25,
            f"المصافحة الموثوقة نجحت: الشهادة صادرة عن جهة اعتماد موثوقة وتطابق النطاق "
            f"{host}. جهة الإصدار: {issuer or 'غير معروفة'}."))
    else:
        reason = _classify_ssl_error(verr) if verr else "لم تستجب الشهادة."
        extra = ""
        if issuer:
            extra += f" جهة الإصدار المعلنة: {issuer}."
        if days_left is not None:
            extra += (f" تنتهي في {not_after_raw}."
                      if days_left >= 0 else f" انتهت منذ {abs(days_left)} يوماً.")
        checks.append(make_check(
            "ssl_trust", "ثقة الشهادة والمطابقة", "critical", "failed", 0, 25,
            f"فشل التحقق من الشهادة: {reason}{extra}",
            "أصدر شهادة صالحة من جهة اعتماد معروفة (مثل Let's Encrypt) وتأكد من "
            "مطابقة النطاق وإرسال السلسلة الوسيطة كاملة."))

    # ── فحص الصلاحية (10 نقاط، متوسط) ──
    if days_left is None:
        checks.append(make_check(
            "ssl_expiry", "صلاحية الشهادة", "medium", "warning", 5, 10,
            "تعذّر قراءة تاريخ انتهاء الشهادة من الاتصال المستقل.",
            "تحقق يدوياً من الشهادة: openssl s_client -connect " + f"{host}:{port}"))
    elif days_left < 0:
        checks.append(make_check(
            "ssl_expiry", "صلاحية الشهادة", "medium", "failed", 0, 10,
            f"الشهادة منتهية الصلاحية منذ {abs(days_left)} يوماً (كانت تنتهي في {not_after_raw}).",
            "جدّد الشهادة فوراً — المتصفحات ترفض الموقع بتحذير أمني كامل."))
    elif days_left <= 30:
        checks.append(make_check(
            "ssl_expiry", "صلاحية الشهادة", "medium", "warning", 5, 10,
            f"الشهادة تنتهي خلال {days_left} يوماً فقط ({not_after_raw}).",
            "جدّد الشهادة قريباً وفعّل التجديد التلقائي إن أمكن."))
    else:
        checks.append(make_check(
            "ssl_expiry", "صلاحية الشهادة", "medium", "passed", 10, 10,
            f"الشهادة صالحة حتى {not_after_raw} (أكثر من 30 يوماً)."))

    # ── 3) بروتوكولات TLS (20 نقطة، عالٍ) ──
    supported_weak = []
    for version, label in WEAK_PROTOCOLS:
        wdata, _werr = _handshake(host, port, probe_timeout, verified=False,
                                  exact_version=version, seclevel0=True)
        if wdata is not None:
            supported_weak.append(label)
    t13_data, _e13 = _handshake(host, port, probe_timeout, verified=False,
                                exact_version=ssl.TLSVersion.TLSv1_3)
    tls13_ok = t13_data is not None

    info["protocols"] = {"TLS 1.0": "TLS 1.0" in supported_weak,
                         "TLS 1.1": "TLS 1.1" in supported_weak,
                         "TLS 1.2": tls12_ok, "TLS 1.3": tls13_ok}

    if supported_weak:
        checks.append(make_check(
            "ssl_protocols", "بروتوكولات TLS", "high", "failed", 0, 20,
            f"الخادم يقبل بروتوكولات قديمة ضعيفة: {' و'.join(supported_weak)} — "
            "تعرض الاتصال لهجمات معروفة (POODLE و Beast و Downgrade).",
            "عطّل TLS 1.0 و TLS 1.1 في إعدادات الخادم واترك TLS 1.2 و 1.3 فقط."))
    elif tls12_ok or tls13_ok:
        versions = " و".join(v for v, ok in
                             (("TLS 1.3", tls13_ok), ("TLS 1.2", tls12_ok)) if ok)
        checks.append(make_check(
            "ssl_protocols", "بروتوكولات TLS", "high", "passed", 20, 20,
            f"يدعم {versions}، ويرفض البروتوكولات القديمة الضعيفة (TLS 1.0/1.1)."))
    else:
        checks.append(make_check(
            "ssl_protocols", "بروتوكولات TLS", "high", "warning", 10, 20,
            "تعذّر التفاوض على أي إصدار TLS في الفحص المستقل — قد يكون الخادم "
            "مقيّداً بعناوين أو شهادات محددة.",
            "تحقق يدوياً من إعدادات TLS في الخادم."))

    # ── 4) قوة الخوارزمية المتفاوض عليها (10 نقاط، متوسط) ──
    cipher_name = cipher12[0] if cipher12 else None
    info["cipher"] = cipher_name
    if cipher_name is None:
        checks.append(make_check(
            "ssl_cipher", "قوة خوارزمية التشفير", "medium", "warning", 5, 10,
            "لم يتم التفاوض على خوارزمية عبر TLS 1.2 في الاتصال المستقل.",
            "تأكد من دعم الخادم لمجموعات تشفير حديثة (AES-GCM / ChaCha20)."))
    elif any(p in cipher_name.upper() for p in WEAK_CIPHER_PATTERNS):
        checks.append(make_check(
            "ssl_cipher", "قوة خوارزمية التشفير", "medium", "failed", 0, 10,
            f"الخوارزمية المتفاوض عليها ({cipher_name}) تعتبر ضعيفة أو مهجورة.",
            "احذف مجموعات التشفير الضعيفة من إعدادات الخادم واعتمد "
            "AES-GCM أو ChaCha20-Poly1305 فقط."))
    else:
        bits = cipher12[2] if cipher12 and len(cipher12) > 2 else "?"
        checks.append(make_check(
            "ssl_cipher", "قوة خوارزمية التشفير", "medium", "passed", 10, 10,
            f"الخوارزمية المتفاوض عليها مع TLS 1.2 قوية: {cipher_name} ({bits} بت)."))

    return {"checks": checks, "info": info}
