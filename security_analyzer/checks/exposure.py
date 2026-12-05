"""فحص الملفات والمسارات المكشوفة — المرحلة الثالثة من المشروع.

يطلب قائمة قصيرة منتقاة يدوياً من المسارات الحساسة الشائعة بطلبات GET خفيفة
(يقرأ 8 كيلوبايت فقط من كل رد)، ويتحقق من **بصمة المحتوى** قبل إعلان أي
كشف — لتجنب الإنذارات الكاذبة مع المواقع التي تعيد 200 لأي مسار.

الاستخدام مسؤول: 13 مساراً فقط بلا أي هجوم عنيف أو تعداد آلاف المسارات،
مع ميزانية زمنية إجمالية توقف الفحص مبكراً إن كان الخادم بطيئاً.

الفحوصات:
  1. ملفات الأسرار         (critical، 25 نقطة): .env و .aws/credentials
  2. مستودع Git المكشوف    (critical، 25 نقطة): .git/HEAD و .git/config
  3. نسخ احتياطية وقواعد   (high، 15 نقطة): backup.zip / .tar.gz / db.sql / dump.sql
  4. أثر خدمات الخادم      (medium، 10 نقاط): phpinfo.php / server-status / .DS_Store / .htaccess
  5. لوحات الإدارة         (low، 5 نقاط): /phpmyadmin/
  6. robots.txt            (معلوماتي): ملخص القواعد المعلنة
"""

from __future__ import annotations

import re
import time
from typing import Any, Callable

import requests

from .base import make_check

MAX_READ = 8192          # أقصى حجم نقرأه من كل رد للتحقق من البصمة
PROBE_TIMEOUT_CAP = 6    # مهلة كل طلب مفرد
BUDGET_CAP = 30          # أقصى زمن إجمالي للفحص بالثواني

# ── بصمات التحقق من المحتوى ──

def _sig_git_head(c: bytes) -> bool:
    return c.lstrip().startswith(b"ref: refs/")


def _sig_git_config(c: bytes) -> bool:
    return b"[core" in c or b"repositoryformatversion" in c


def _sig_env(c: bytes) -> bool:
    # سطران على الأقل بالشكل KEY=VALUE (أسماء متغيرات بيئة)
    return len(re.findall(rb"^[A-Za-z_][A-Za-z0-9_.]*\s*=", c, re.M)) >= 2


def _sig_aws(c: bytes) -> bool:
    return b"aws_access_key_id" in c.lower()


def _sig_zip(c: bytes) -> bool:
    return c.startswith(b"PK\x03\x04")


def _sig_gzip(c: bytes) -> bool:
    return c.startswith(b"\x1f\x8b")


def _sig_sql(c: bytes) -> bool:
    cu = c.upper()
    return b"CREATE TABLE" in cu or b"INSERT INTO" in cu


def _sig_dsstore(c: bytes) -> bool:
    return c.startswith(b"\x00\x00\x00\x01Bud1")


def _sig_htaccess(c: bytes) -> bool:
    return bool(re.search(
        rb"Rewrite(Rule|Cond)|<Files|Deny from|AuthType|Options\s+[-+]", c, re.I))


def _sig_phpinfo(c: bytes) -> bool:
    return b"phpinfo()" in c or b"PHP Version" in c


def _sig_server_status(c: bytes) -> bool:
    return b"apache server status" in c.lower()


def _sig_phpmyadmin(c: bytes) -> bool:
    return b"phpMyAdmin" in c


# المسارات المنتقاة: (المسار، المجموعة، بصمة التحقق)
PROBES: list[tuple[str, str, Callable[[bytes], bool]]] = [
    ("/.git/HEAD", "git", _sig_git_head),
    ("/.git/config", "git", _sig_git_config),
    ("/.env", "secrets", _sig_env),
    ("/.aws/credentials", "secrets", _sig_aws),
    ("/backup.zip", "backups", _sig_zip),
    ("/backup.tar.gz", "backups", _sig_gzip),
    ("/db.sql", "backups", _sig_sql),
    ("/dump.sql", "backups", _sig_sql),
    ("/phpinfo.php", "artifacts", _sig_phpinfo),
    ("/server-status", "artifacts", _sig_server_status),
    ("/.DS_Store", "artifacts", _sig_dsstore),
    ("/.htaccess", "artifacts", _sig_htaccess),
    ("/phpmyadmin/", "admin", _sig_phpmyadmin),
]

ARTIFACTS_HIGH = {"/phpinfo.php", "/server-status"}


def _probe_one(session: requests.Session, url: str, sig: Callable[[bytes], bool],
               timeout: float) -> str:
    """يفحص مساراً واحداً ويعيد حالته دون تحميل المحتوى كاملاً."""
    with session.get(url, stream=True, timeout=timeout,
                     allow_redirects=False) as r:
        if r.status_code == 200:
            buf = bytearray()
            for chunk in r.iter_content(4096):
                buf += chunk
                if len(buf) >= MAX_READ:
                    break
            return "exposed" if sig(bytes(buf)) else "not_found"
        if r.status_code in (301, 302, 303, 307, 308):
            return "redirect"
        if r.status_code in (401, 403):
            return "protected"
        return "missing"


def _check_robots(session: requests.Session, base_url: str,
                  timeout: float) -> dict[str, Any] | None:
    """يلخص robots.txt إن وجد (معلومات علنية فقط)."""
    try:
        url = base_url.rstrip("/") + "/robots.txt"
        with session.get(url, stream=True, timeout=timeout,
                         allow_redirects=False) as r:
            if r.status_code != 200:
                return None
            buf = bytearray()
            for chunk in r.iter_content(4096):
                buf += chunk
                if len(buf) >= 16384:
                    break
            content = bytes(buf)
            if b"user-agent" not in content.lower():
                return None  # رد عام وليس ملف robots فعلياً
            text = content.decode("utf-8", "ignore")
            disallows = [ln.split(":", 1)[1].strip()
                         for ln in text.splitlines()
                         if ln.lower().startswith("disallow:")]
            return {"disallow_count": len(disallows),
                    "sample": disallows[:5]}
    except requests.RequestException:
        return None


def analyze_exposure(base_url: str, timeout: int = 10,
                     user_agent: str = "SecurityAnalyzer/0.3") -> dict[str, Any]:
    """يفحص المسارات المكشوفة على الموقع النهائي ويعيد الفحوصات والنتائج."""
    per_req = max(2, min(timeout, PROBE_TIMEOUT_CAP))
    budget = min(max(timeout * 1.5, 12), BUDGET_CAP)
    findings: list[dict[str, Any]] = []
    hits: dict[str, list[str]] = {"git": [], "secrets": [], "backups": [],
                                  "artifacts": [], "admin": []}
    truncated = False
    start = time.monotonic()

    with requests.Session() as session:
        session.headers["User-Agent"] = user_agent
        for path, group, sig in PROBES:
            if time.monotonic() - start > budget:
                truncated = True
                break
            url = base_url.rstrip("/") + path
            try:
                state = _probe_one(session, url, sig, per_req)
            except requests.RequestException:
                state = "error"
            findings.append({"path": path, "group": group, "state": state})
            if state == "exposed":
                hits[group].append(path)

        robots = _check_robots(session, base_url, per_req)

    elapsed = round(time.monotonic() - start, 1)
    checks: list[dict[str, Any]] = []

    # ── 1) ملفات الأسرار (critical، 25) ──
    if hits["secrets"]:
        names = " و".join(hits["secrets"])
        checks.append(make_check(
            "exposure_secrets", "ملفات الأسرار المكشوفة", "critical", "failed", 0, 25,
            f"ملفات أسرار متاحة للعموم عبر الويب: {names} — قد تحتوي كلمات مرور "
            "قواعد البيانات ومفاتيح API والتوكنات. (لا نعرض محتواها في التقرير "
            "حسناً لأمنك، لكن أي شخص يستطيع تحميلها الآن)",
            "انقل الملفات خارج جذر الويب وأوقف خدمتها فوراً، ثم **بدّل كل الأسرار** "
            "التي كانت فيها — أي ملف أسرار مكشوف يعتبر مُخترقاً."))
    else:
        checks.append(make_check(
            "exposure_secrets", "ملفات الأسرار المكشوفة", "critical", "passed", 25, 25,
            "لا توجد ملفات أسرار شائعة متاحة للعموم (.env / .aws/credentials)."))

    # ── 2) مستودع Git (critical، 25) ──
    if hits["git"]:
        names = " و".join(hits["git"])
        checks.append(make_check(
            "exposure_git", "مستودع Git المكشوف", "critical", "failed", 0, 25,
            f"مستودع Git مُتاح للتنزيل: {names} — يمكن لأي شخص استعادة **كامل الشيفرة "
            "المصدرية** وتاريخ الالتزامات من هذا المجلد.",
            "احجب مجلد .git كلياً في الخادم (مثل قاعدة في Nginx/Apache أو "
            ".htaccess) وأعد نشر الموقع بنسخة نظيفة بلا مجلد النسخة."))
    else:
        checks.append(make_check(
            "exposure_git", "مستودع Git المكشوف", "critical", "passed", 25, 25,
            "لا يوجد مستودع Git متاح للتنزيل عبر الويب."))

    # ── 3) النسخ الاحتياطية وقواعد البيانات (high، 15) ──
    if hits["backups"]:
        names = " و".join(hits["backups"])
        checks.append(make_check(
            "exposure_backups", "النسخ الاحتياطية وقواعد البيانات", "high", "failed", 0, 15,
            f"ملفات نسخ احتياطية/تصدير متاحة للتحميل: {names} — قد تحوي الشيفرة "
            "أو بيانات قاعدة البيانات كاملة أو إعدادات الإنتاج.",
            "احذف النسخ الاحتياطية من الخادم العام واحفظها في تخزين خارجي محمي، "
            "وأضف قواعد رفض لمساراتها في الخادم."))
    else:
        checks.append(make_check(
            "exposure_backups", "النسخ الاحتياطية وقواعد البيانات", "high", "passed", 15, 15,
            "لا توجد نسخ احتياطية أو تصديرات قواعد بيانات شائعة متاحة للتحميل."))

    # ── 4) أثر خدمات الخادم (medium، 10) ──
    high_hits = [p for p in hits["artifacts"] if p in ARTIFACTS_HIGH]
    low_hits = [p for p in hits["artifacts"] if p not in ARTIFACTS_HIGH]
    if high_hits:
        names = " و".join(high_hits)
        checks.append(make_check(
            "exposure_artifacts", "أثر خدمات الخادم", "medium", "failed", 0, 10,
            f"خدمات تكشف معلومات حساسة متاحة: {names} — phpinfo يفصح عن إعدادات "
            "PHP كاملة ومسارات النظام، وserver-status يفصح عن الطلبات النشطة "
            "والعناوين المتصلة.",
            "احذف ملف phpinfo من الخادم العام، وقصر server-status على عناوين "
            "موثوقة أو أوقفه."))
    elif low_hits:
        names = " و".join(low_hits)
        checks.append(make_check(
            "exposure_artifacts", "أثر خدمات الخادم", "medium", "warning", 5, 10,
            f"ملفات أثر متاحة: {names} — كل واحدة تكشف تفاصيل عن بيئة الخادم "
            "تساعد في استهدافه (قوائم ملفات، قواعد إعادة كتابة، أسماء مسارات).",
            "احذف ملفات الأثر هذه من جذر الويب أو احجبها في إعدادات الخادم."))
    else:
        checks.append(make_check(
            "exposure_artifacts", "أثر خدمات الخادم", "medium", "passed", 10, 10,
            "لا يوجد أثر لخدمات الخادم (phpinfo / server-status / .DS_Store / "
            ".htaccess) متاح للعموم."))

    # ── 5) لوحات الإدارة (low، 5) ──
    if hits["admin"]:
        names = " و".join(hits["admin"])
        checks.append(make_check(
            "exposure_admin", "لوحات الإدارة المكشوفة", "low", "warning", 2, 5,
            f"لوحة إدارة متاحة للعموم: {names} — ترفع سطوح الهجوم وتكون هدفاً "
            "لأنظمة التخمين الآلي لبيانات الدخول.",
            "قصر الوصول إلى اللوحة على عناوين IP موثوقة عبر إعدادات الخادم أو VPN، "
            "وفعّل المصادقة الثنائية عليها."))
    else:
        checks.append(make_check(
            "exposure_admin", "لوحات الإدارة المكشوفة", "low", "passed", 5, 5,
            "لا توجد لوحات إدارة شائعة (phpMyAdmin) متاحة للعموم."))

    # ── 6) robots.txt (معلوماتي) ──
    if robots:
        sample = ("، أمثلة: " + "، ".join(robots["sample"])) if robots["sample"] else ""
        details = (f"الملف موجود ويعلن {robots['disallow_count']} قاعدة "
                   f"Disallow{sample}. الملف علني بطبيعته لكن قواعده تكشف "
                   "أحياناً مسارات حساسة يستغلها المهاجمون.")
        if truncated:
            details += " (تنبيه: انتهت الميزانية الزمنية قبل فحص كل المسارات)"
        checks.append(make_check("exposure_robots", "ملف robots.txt", "info",
                                 "info", 0, 0, details))
    else:
        checks.append(make_check("exposure_robots", "ملف robots.txt", "info",
                                 "info", 0, 0,
                                 "الملف غير موجود — مقبول تماماً؛ ذكرناه لأنه "
                                 "أول ما يقرأه المهاجمون لمعرفة المسارات المخفية."
                                 + (" (تنبيه: انتهت الميزانية الزمنية قبل فحص كل المسارات)"
                                    if truncated else "")))

    info = {
        "base_url": base_url,
        "scanned_paths": len(findings),
        "total_paths": len(PROBES),
        "elapsed_s": elapsed,
        "truncated": truncated,
        "robots": robots,
        "findings": findings,
    }
    return {"checks": checks, "info": info}
