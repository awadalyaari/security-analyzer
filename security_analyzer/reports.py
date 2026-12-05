"""توليد التقارير بصيغ متعددة — JSON و HTML مستقل قابل للطباعة PDF.

HTML يعمل كملف واحد مستقل (CSS مدمج، عربي RTL) يُفتح في أي متصفح،
وطباعته من المتصفح تنتج PDF كاملاً بجودة عربية مثالية — بلا اعتماديات
إضافية على المشروع.
"""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import __version__

_TPL_DIR = Path(__file__).resolve().parent.parent / "templates"
_env = Environment(loader=FileSystemLoader(str(_TPL_DIR)),
                   autoescape=select_autoescape(["html"]))

STATUS_AR = {"passed": "✔ ناجح", "warning": "⚠ تحذير",
             "failed": "✘ فاشل", "info": "معلومة"}
SEVERITY_AR = {"critical": "حرج", "high": "عالٍ", "medium": "متوسط",
               "low": "منخفض", "info": "معلوماتي"}


def to_json(result: dict) -> str:
    """النتيجة الكاملة بصيغة JSON مقروءة."""
    return json.dumps(result, ensure_ascii=False, indent=2)


def to_html(result: dict) -> str:
    """تقرير HTML مستقل بملف واحد (يُطبع PDF من المتصفح مباشرة)."""
    tpl = _env.get_template("export_report.html")
    return tpl.render(
        r=result,
        version=__version__,
        status_ar=STATUS_AR,
        severity_ar=SEVERITY_AR,
    )
