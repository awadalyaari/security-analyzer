"""واجهة الويب لمحلّل الأمان — مبنية على Flask فوق محرّك الفحص المشترك.

التشغيل:
    python app.py          # ثم افتح http://localhost:5000
"""

from __future__ import annotations

from flask import (Flask, Response, abort, jsonify, redirect, render_template,
                   request, url_for)

from security_analyzer import __version__, monitor, reports, storage
from security_analyzer.scanner import (DEFAULT_TIMEOUT, ScanError, normalize_url,
                                       scan)

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False


def _render_report(result: dict, error: str = "", hint: str = "", url: str = ""):
    """يصيّر صفحة التقرير مع المقارنة بالفحص السابق إن وجد.

    يحفظ الفحص في السجل، وإن كان الهدف موقعاً متابَعاً يزامن سجل المراقبة
    ويولّد تنبيهات التراجع تلقائياً.
    """
    scan_id = None
    cmp = None
    if not error:
        try:
            scan_id = storage.save_scan(result)
            result["scan_id"] = scan_id
            site = (storage.get_site_by_url(result.get("final_url", ""))
                    or storage.get_site_by_url(result.get("url", "")))
            if site:
                storage.record_monitored_scan(site, result)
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
    return render_template("index.html", version=__version__,
                           unacked_alerts=storage.unacked_count())


@app.route("/scan", methods=["POST"])
def do_scan():
    url = (request.form.get("url") or "").strip()
    if not url:
        return render_template("index.html", version=__version__,
                               unacked_alerts=storage.unacked_count(),
                               error="أدخل عنوان الموقع أولاً.")
    timeout = request.form.get("timeout", type=int, default=DEFAULT_TIMEOUT) or DEFAULT_TIMEOUT
    result = scan(url, timeout=min(max(timeout, 3), 30))
    if not result.get("ok"):
        return render_template(
            "index.html", version=__version__,
            unacked_alerts=storage.unacked_count(),
            error=result.get("error", "فشل الفحص."),
            hint=result.get("hint", ""), url=url,
        )
    return _render_report(result)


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


# ── المراقبة المستمرة (المرحلة السادسة) ──

@app.route("/sites")
def sites_page():
    error = request.args.get("error", "")
    sites_view = []
    for s in storage.list_sites():
        view = dict(s)
        view["due"] = monitor.is_due(s)
        view["minutes_left"] = monitor.minutes_until_due(s)
        sites_view.append(view)
    return render_template("sites.html", sites=sites_view, version=__version__,
                           unacked_alerts=storage.unacked_count(), error=error)


@app.route("/sites/add", methods=["POST"])
def sites_add():
    url = (request.form.get("url") or "").strip()
    interval = request.form.get("interval", type=int) or monitor.DEFAULT_INTERVAL_MIN
    interval = min(max(interval, 5), 1440)
    if not url:
        return redirect(url_for("sites_page", error="أدخل عنوان الموقع أولاً."))
    try:
        url = normalize_url(url)
    except ScanError as exc:
        return redirect(url_for("sites_page", error=str(exc)))
    storage.add_site(url, interval_minutes=interval)
    return redirect(url_for("sites_page"))


@app.route("/sites/<int:site_id>/scan", methods=["POST"])
def sites_scan(site_id: int):
    site = storage.get_site(site_id)
    if not site:
        abort(404)
    result = scan(site["url"], timeout=DEFAULT_TIMEOUT)
    if not result.get("ok"):
        return redirect(url_for("sites_page",
                                error=result.get("error", "فشل الفحص.")))
    # record_monitored_scan يحفظ الفحص ويحدّث الموقع ويولّد تنبيهات التراجع
    storage.record_monitored_scan(site, result)
    return redirect(url_for("report", scan_id=result["scan_id"]))


@app.route("/sites/<int:site_id>/delete", methods=["POST"])
def sites_delete(site_id: int):
    storage.remove_site(site_id)
    return redirect(url_for("sites_page"))


@app.route("/alerts")
def alerts_page():
    rows = storage.list_alerts(unacked_only=False, limit=200)
    return render_template("alerts.html", alerts=rows, version=__version__)


@app.route("/alerts/ack", methods=["POST"])
def alerts_ack():
    storage.ack_alerts()
    return redirect(url_for("alerts_page"))


@app.route("/api/scan")
def api_scan():
    """واجهة برمجية JSON للاستخدام الآلي."""
    url = (request.args.get("url") or "").strip()
    timeout = request.args.get("timeout", type=int, default=DEFAULT_TIMEOUT) or DEFAULT_TIMEOUT
    result = scan(url, timeout=min(max(timeout, 3), 30))
    if result.get("ok") and request.args.get("save", "1") != "0":
        try:
            result["scan_id"] = storage.save_scan(result)
            site = (storage.get_site_by_url(result.get("final_url", ""))
                    or storage.get_site_by_url(result.get("url", "")))
            if site:
                storage.record_monitored_scan(site, result)
        except Exception:
            pass
    return jsonify(result), (200 if result.get("ok") else 400)


if __name__ == "__main__":
    # 0.0.0.0 حتى تعمل المعاينة من بيئات الاستضافة
    app.run(host="0.0.0.0", port=5000, debug=False)
