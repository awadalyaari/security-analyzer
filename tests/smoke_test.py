"""اختبار دخان شامل — يعمل بمكتبة Python القياسية فقط (بلا pytest).

يشغّل خادمَي اختبار محليين (موقع مكشوف عمداً + موقع نظيف) ثم يفحصهما
بالمحرّك الكامل ويتحقق من النتائج المتوقعة فحصاً فحصاً:

    .venv/bin/python tests/smoke_test.py
"""

from __future__ import annotations

import socketserver
import sys
import threading
import http.server
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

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
