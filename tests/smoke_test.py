"""اختبار دخان شامل — يعمل بمكتبة Python القياسية فقط (بلا pytest).

يشغّل خادمَي اختبار محليين (موقع مكشوف عمداً + موقع نظيف) ثم يفحصهما
بالمحرّك الكامل ويتحقق من النتائج المتوقعة فحصاً فحصاً:

    .venv/bin/python tests/smoke_test.py
"""

from __future__ import annotations

import copy
import json
import os
import socketserver
import sys
import tempfile
import threading
import http.server
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from security_analyzer import monitor, reports, storage  # noqa: E402
from security_analyzer.checks.base import compute_score  # noqa: E402
from security_analyzer.scanner import scan  # noqa: E402
from tests.fixture_server import Handler as ExposedHandler  # noqa: E402

CLEAN_PORT, EXPOSED_PORT = 8791, 8790

CLEAN_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
]


class CleanHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><body>clean site</body></html>"
        self.send_response(200)
        for k, v in CLEAN_HEADERS:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TS(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start(port, handler):
    srv = TS(("127.0.0.1", port), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def get_check(result, cid):
    return next((c for c in result["checks"] if c["id"] == cid), None)


def main() -> int:
    failures = []

    def expect(cond, label):
        print(("  ✔ " if cond else "  ✘ ") + label)
        if not cond:
            failures.append(label)

    servers = [start(CLEAN_PORT, CleanHandler), start(EXPOSED_PORT, ExposedHandler)]

    print("== 1) الموقع المكشوف عمداً ==")
    r = scan(f"http://127.0.0.1:{EXPOSED_PORT}", timeout=10)
    expect(r["ok"], "الفحص نجح")
    ids = {c["id"] for c in r["checks"]}
    for cid in ("exposure_secrets", "exposure_git", "exposure_backups",
                "exposure_artifacts", "exposure_admin", "exposure_robots"):
        expect(cid in ids, f"فحص موجود: {cid}")
    expect(get_check(r, "exposure_secrets")["status"] == "failed"
           and get_check(r, "exposure_secrets")["points"] == 0, ".env مكشوف → فاشل 0/25")
    expect(get_check(r, "exposure_git")["status"] == "failed", "Git مكشوف → فاشل")
    expect(get_check(r, "exposure_backups")["status"] == "failed", "backup.zip و dump.sql → فاشل")
    expect(get_check(r, "exposure_artifacts")["status"] == "failed", "phpinfo → فاشل")
    expect(get_check(r, "exposure_admin")["status"] == "warning", "phpMyAdmin → تحذير")
    expect((r.get("exposure") or {}).get("robots", {}).get("disallow_count") == 2,
           "robots.txt: قاعدتا Disallow")
    states = {f["path"]: f["state"] for f in r["exposure"]["findings"]}
    expect(states.get("/.env") == "exposed" and states.get("/db.sql") == "not_found",
           "دقة البصمات: .env مكشوف بينما db.sql غير موجود → not_found")
    expect(r["summary"]["failed"] >= 4, "الملخص يحسب الفحوصات الفاشلة")

    print("== 2) الموقع النظيف ==")
    r2 = scan(f"http://127.0.0.1:{CLEAN_PORT}", timeout=10)
    for cid in ("exposure_secrets", "exposure_git", "exposure_backups",
                "exposure_artifacts", "exposure_admin"):
        c = get_check(r2, cid)
        expect(c["status"] == "passed" and c["points"] == c["max_points"],
               f"{cid}: نظيف → كامل النقاط")
    expect(get_check(r2, "exposure_robots")["status"] == "info", "robots غير موجود → معلوماتي")

    print("== 3) البنية الموحّدة لكل النتائج ==")
    required = {"id", "title", "severity", "status", "points", "max_points",
                "details", "recommendation"}
    expect(all(required <= set(c) for c in r["checks"] + r2["checks"]),
           "كل فحص يحمل الحقول الثمانية المطلوبة")

    print("== 4) السجل (SQLite) والمقارنات والتصدير ==")
    os.environ["SECURITY_ANALYZER_DB"] = os.path.join(tempfile.mkdtemp(), "smoke.db")
    sid1 = storage.save_scan(r)       # الموقع المكشوف (8790)
    sid2 = storage.save_scan(r2)      # الموقع النظيف (8791)
    sid3 = storage.save_scan(dict(r2))  # فحص ثانٍ لنفس الهدف النظيف
    expect(len(storage.list_scans()) == 3, "السجل يحفظ الفحوصات الثلاثة")
    full = storage.get_scan(sid1)
    expect(full is not None and full["score"] == r["score"]
           and full["scan_id"] == sid1, "استرجاع فحص محفوظ كامل مع رقمه")
    prev = storage.previous_scan(r2["final_url"], sid3)
    expect(prev is not None and prev.get("scan_id") == sid2,
           "previous_scan يجلب آخر فحص لنفس الوجهة النهائية")
    cmp = storage.compare_scans(r2, storage.get_scan(sid1))
    expect(cmp["score_delta"] > 0, "المقارنة: فرق الدرجة موجب (مكشوف → نظيف)")
    improved = {c["id"] for c in cmp["changes"] if c["direction"] == "improved"}
    expect({"exposure_secrets", "exposure_git"} <= improved,
           "المقارنة: تحسّن فحوصات الأسرار وGit")
    expect(all(c["direction"] == "improved" for c in cmp["changes"]),
           "المقارنة: لا يوجد أي تراجع")
    html = reports.to_html(r2)
    expect(html.lstrip().startswith("<!DOCTYPE html") and str(r2["score"]) in html,
           "تصدير HTML مستقل يحمل الدرجة")
    expect(json.loads(reports.to_json(r2))["score"] == r2["score"], "تصدير JSON صالح")

    print("== 5) فحوصات المحتوى وDNS (وحدات نقية + حقن محاكي) ==")
    from security_analyzer.checks.content import analyze_content
    from security_analyzer.checks.dns import analyze_dns

    bad_html = ('<html><script src="http://evil.example/x.js"></script>'
                '<img src="http://pics.example/a.png">'
                '<form action="http://login.example/post"><input type="password"></form>'
                '<a href="http://demo.example/home">home</a></html>')
    cb = {c["id"]: c for c in analyze_content(bad_html, "https://demo.example/")["checks"]}
    expect(cb["content_mixed"]["status"] == "failed", "مزج نشط (script http) → فاشل")
    expect(cb["content_forms"]["status"] == "failed", "نموذج يرسل إلى http → فاشل")
    expect(cb["content_links"]["status"] == "warning", "رابط داخلي واحد نازل → تحذير")
    clean_html = ('<html><script src="/app.js"></script>'
                  '<form action="/login"><input type="password"></form></html>')
    cc = {c["id"]: c for c in analyze_content(clean_html, "https://demo.example/")["checks"]}
    expect(all(cc[k]["status"] == "passed" for k in ("content_mixed", "content_forms",
                                                     "content_links")),
           "صفحة نظيفة → الفحوصات الثلاثة كاملة النقاط")
    ch = analyze_content(bad_html, "http://demo.example/")["checks"]
    expect(len(ch) == 1 and ch[0]["status"] == "info", "صفحة HTTP → فحص معلوماتي واحد")

    def fake_doh_signed(name, rtype, timeout):
        if rtype == "DNSKEY":
            return {"Status": 0, "Answer": [{"type": 48, "data": "257 3 8 fake"}]}
        if rtype == "TXT" and name.startswith("_dmarc"):
            return {"Status": 0, "Answer": [{"type": 16, "data": '"v=DMARC1; p=quarantine"'}]}
        if rtype == "TXT":
            return {"Status": 0, "Answer": [{"type": 16, "data": '"v=spf1 ~all"'}]}
        if rtype == "MX":
            return {"Status": 0, "Answer": [{"type": 15, "data": "10 mail.example.com."}]}
        return {"Status": 0, "Answer": []}

    d1 = {c["id"]: c for c in analyze_dns("signed.example", 5,
                                          doh_fetch=fake_doh_signed)["checks"]}
    expect(d1["dns_dnssec"]["status"] == "passed", "DNSSEC موقّع → ناجح")
    expect(d1["dns_email"]["status"] == "passed", "SPF+DMARC+MX → ناجح")

    d2 = {c["id"]: c for c in analyze_dns("plain.example", 5,
                                          doh_fetch=lambda n, t, to: {"Status": 0, "Answer": []})["checks"]}
    expect(d2["dns_dnssec"]["status"] == "warning", "بلا توقيع → تحذير")
    expect(d2["dns_email"]["status"] == "warning", "بلا سجلات بريد وبلا MX → تحذير")

    d3 = {c["id"]: c for c in analyze_dns("down.example", 5,
                                          doh_fetch=lambda n, t, to: None)["checks"]}
    expect(all(d3[k]["status"] == "info" for k in ("dns_dnssec", "dns_email")),
           "فشل المحلّل → حالات معلوماتية لا فشل")

    print("== 6) المراقبة المستمرة والتنبيهات ==")
    target_url = r2["final_url"]  # http://127.0.0.1:8791/
    sid_site, created = storage.add_site(target_url)
    expect(created, "إضافة موقع إلى المراقبة")
    _sid_dup, created_dup = storage.add_site(target_url)
    expect(not created_dup and _sid_dup == sid_site, "منع تكرار الموقع نفسه")
    site = storage.get_site(sid_site)
    expect(site is not None and monitor.is_due(site),
           "موقع بلا فحص سابق → مستحق الآن")

    # نسخة متدهورة: فحص ملفات الأسرار يفشل
    regressed = copy.deepcopy(r2)
    for c in regressed["checks"]:
        if c["id"] == "exposure_secrets":
            c["status"], c["points"] = "failed", 0
    regressed["score"], regressed["grade"], regressed["summary"] = \
        compute_score(regressed["checks"])

    queue = [dict(r2), regressed]

    def fake_scan(url, timeout=10):
        return copy.deepcopy(queue.pop(0))

    now = datetime.now(timezone.utc)
    out1 = monitor.run_due_checks(scan_fn=fake_scan, now=now)
    expect(len(out1["ran"]) == 1 and out1["ran"][0].get("alerts") == 0,
           "أول فحص للمراقبة → بلا تنبيهات")
    site = storage.get_site(sid_site)
    expect(site["last_score"] == r2["score"] and not monitor.is_due(site, now),
           "الدرجة حُفظت والموقع صار غير مستحق")
    out2 = monitor.run_due_checks(scan_fn=fake_scan,
                                  now=now + timedelta(minutes=120))
    expect(len(out2["ran"]) == 1 and len(out2["alerts"]) == 1,
           "بعد انقضاء الفاصل → فحص جديد وكشف التراجع")
    expect(out2["alerts"][0]["message"].startswith("تراجع")
           and "ملفات الأسرار" in out2["alerts"][0]["message"],
           "نص التنبيه يشرح البند المتدهور")
    site = storage.get_site(sid_site)
    expect(site["last_score"] == regressed["score"] < r2["score"],
           "درجة الموقع تابعت التراجع")
    expect(storage.unacked_count() == 1, "تنبيه غير مؤكد واحد")
    alert_rows = storage.list_alerts()
    expect(alert_rows[0]["site_url"] == target_url and alert_rows[0]["kind"] == "regressed",
           "التنبيه مرتبط بموقعه ونوعه صحيح")
    storage.ack_alerts()
    expect(storage.unacked_count() == 0, "التأكيد يخفي التنبيهات")
    storage.remove_site(sid_site)
    expect(storage.get_site(sid_site) is None and storage.list_alerts() == [],
           "إزالة الموقع تحذف تنبيهاته (CASCADE)")

    for s in servers:
        s.shutdown()

    print()
    if failures:
        print(f"فشل {len(failures)} اختباراً: {failures}")
        return 1
    print("✔✔ كل اختبارات الدخان نجحت")
    return 0


if __name__ == "__main__":
    sys.exit(main())
