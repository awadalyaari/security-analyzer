"""واجهة الويب لمحلّل الأمان — مبنية على Flask فوق محرّك الفحص المشترك.

التشغيل:
    python app.py          # ثم افتح http://localhost:5000
"""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from security_analyzer import __version__
from security_analyzer.scanner import DEFAULT_TIMEOUT, scan

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False


@app.route("/")
def index():
    return render_template("index.html", version=__version__)


@app.route("/scan", methods=["POST"])
def do_scan():
    url = (request.form.get("url") or "").strip()
    if not url:
        return render_template("index.html", version=__version__,
                               error="أدخل عنوان الموقع أولاً.")
    timeout = request.form.get("timeout", type=int, default=DEFAULT_TIMEOUT) or DEFAULT_TIMEOUT
    result = scan(url, timeout=min(max(timeout, 3), 30))
    if not result.get("ok"):
        return render_template("index.html", version=__version__,
                               error=result.get("error", "فشل الفحص."),
                               hint=result.get("hint", ""), url=url)
    return render_template("report.html", r=result, version=__version__)


@app.route("/api/scan")
def api_scan():
    """واجهة برمجية JSON للاستخدام الآلي."""
    url = (request.args.get("url") or "").strip()
    timeout = request.args.get("timeout", type=int, default=DEFAULT_TIMEOUT) or DEFAULT_TIMEOUT
    result = scan(url, timeout=min(max(timeout, 3), 30))
    return jsonify(result), (200 if result.get("ok") else 400)


if __name__ == "__main__":
    # 0.0.0.0 حتى تعمل المعاينة من بيئات الاستضافة
    app.run(host="0.0.0.0", port=5000, debug=False)
