"""خادم تجريبي بمسارات مكشوفة عمداً — لأغراض الاختبار والعرض فقط.

يشغّل موقعاً محلياً على المنفذ 8790 يحتوي ملفات "مكشوفة" وهمية (محتوى غير
حقيقي بالكامل) لتجربة فحوصات التعرض واختبارها:

    python tests/fixture_server.py          # ثم: python cli.py http://127.0.0.1:8790
"""

from __future__ import annotations

import http.server
import socketserver

PORT = 8790

# المسارات المكشوفة عمداً — كل المحتوى وهمي وغير حقيقي
EXPOSURES = {
    "/.git/HEAD": (b"ref: refs/heads/main\n", "text/plain"),
    "/.git/config": (b"[core]\n\trepositoryformatversion = 0\n"
                     b"\turl = https://example.com/repo.git\n", "text/plain"),
    "/.env": (b"APP_KEY=FAKE-demo-key-123\nDB_PASSWORD=FAKE-hunter2\n"
              b"APP_NAME=demo-site\n", "text/plain"),
    "/backup.zip": (b"PK\x03\x04" + b"\x00" * 200, "application/zip"),
    "/dump.sql": (b"-- MySQL dump\nCREATE TABLE users (\n  id INT\n);\n"
                  b"INSERT INTO users VALUES (1);\n", "application/sql"),
    "/phpinfo.php": (b"<html><body>phpinfo()<br>PHP Version 8.1.0</body></html>",
                     "text/html"),
    "/phpmyadmin/": (b"<html><title>phpMyAdmin</title><body>Login</body></html>",
                     "text/html"),
    "/robots.txt": (b"User-agent: *\nDisallow: /admin\nDisallow: /private/\n",
                    "text/plain"),
}

HOME = b"<html><body><h1>demo site with exposures</h1></body></html>"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        item = EXPOSURES.get(self.path)
        if item:
            body, ctype = item
            code = 200
        else:
            body, ctype = HOME, "text/html"
            code = 200
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    with Server(("127.0.0.1", PORT), Handler) as srv:
        print(f"fixture server with exposures on http://127.0.0.1:{PORT}")
        srv.serve_forever()
