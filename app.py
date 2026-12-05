"""واجهة الويب لمحلّل الأمان — مبنية على Flask فوق محرّك الفحص المشترك.

التشغيل:
    python app.py          # ثم افتح http://localhost:5000
"""

from __future__ import annotations

from flask import Flask, Response, abort, jsonify, render_template, request

from security_analyzer import __version__, reports, storage
from security_analyzer.scanner import DEFAULT_TIMEOUT, scan

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False


def _render_report(result: dict, error: str = "", hint: str = "", url: str = ""):
    """يصيّر صفحة التقرير مع المقارنة بالفحص السابق إن وجد."""
    scan_id = None
    cmp = None
    if not error:
        try:
            scan_id = storage.save_scan(result)
            prev = storage.previous_scan(result.get("final_url", ""), scan_id)
            if prev:
                cmp = storage.compare_scans(result, prev)
        except Exception:
            scan_id = None
    return render_template(
        "report.html", r=result, version=__version__,
        scan_id=scan_id, cmp=cmp, error=error, hint=hint, url=url,
    )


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
        return _render_report_error(result, url)
    return _render_report(result)


def _render_report_error(result: dict, url: str):
    """صفحة الخطأ مع إبقاء تشخيص SSL إن وجد."""
    return render_template(
        "index.html", version=__version__,
        error=result.get("error", "فشل الفحص."),
        hint=result.get("hint", ""), url=url,
    )


@app.route("/history")
def history():
    rows = storage.list_scans(limit=100)
    return render_template("history.html", rows=rows, version=__version__)


@app.route("/report/<int:scan_id>")
def report(scan_id: int):
    stored = storage.get_scan(scan_id)
    if not stored:
        abort(404)
    prev = storage.previous_scan(stored.get("final_url", ""), scan_id)
    cmp = storage.compare_scans(stored, prev) if prev else None
    return render_template("report.html", r=stored, version=__version__,
                           scan_id=scan_id, cmp=cmp)


@app.route("/export/<int:scan_id>/<fmt>")
def export_scan(scan_id: int, fmt: str):
    if fmt not in ("html", "json"):
        abort(400)
    stored = storage.get_scan(scan_id)
    if not stored:
        abort(404)
    if fmt == "json":
        body = reports.to_json(stored)
        mimetype = "application/json"
    else:
        body = reports.to_html(stored)
        mimetype = "text/html"
    return Response(
        body, mimetype=mimetype,
        headers={"Content-Disposition":
                 f"attachment; filename=scan-{scan_id}.{fmt}"},
    )


@app.route("/api/scan")
def api_scan():
    """واجهة برمجية JSON للاستخدام الآلي."""
    url = (request.args.get("url") or "").strip()
    timeout = request.args.get("timeout", type=int, default=DEFAULT_TIMEOUT) or DEFAULT_TIMEOUT
    result = scan(url, timeout=min(max(timeout, 3), 30))
    if result.get("ok") and request.args.get("save", "1") != "0":
        try:
            result["scan_id"] = storage.save_scan(result)
        except Exception:
            pass
    return jsonify(result), (200 if result.get("ok") else 400)


if __name__ == "__main__":
    # 0.0.0.0 حتى تعمل المعاينة من بيئات الاستضافة
    app.run(host="0.0.0.0", port=5000, debug=False)
