"""
PDF report generation with ReportLab.
Builds a clean, printable investigation report from a stored report dict.
"""
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

NAVY = colors.HexColor("#0b1220")
BLUE = colors.HexColor("#2563eb")
GREY = colors.HexColor("#64748b")
LEVEL_COLORS = {
    "Low": colors.HexColor("#16a34a"),
    "Medium": colors.HexColor("#ca8a04"),
    "High": colors.HexColor("#ea580c"),
    "Critical": colors.HexColor("#dc2626"),
}
STATUS_COLORS = {
    "passed": colors.HexColor("#16a34a"), "flagged": colors.HexColor("#dc2626"),
    "unavailable": colors.HexColor("#64748b"), "skipped": colors.HexColor("#94a3b8"),
}


def _p(text, style):
    return Paragraph(escape(str(text)), style)


def _fmt_time(ts):
    try:
        return datetime.fromisoformat(ts).strftime("%d %b %Y, %H:%M:%S UTC")
    except Exception:
        return ts


def build_pdf(report: dict) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm,
                            title=f"PhishTrace Report #{report.get('id', '')}", author="PhishTrace")
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=10, leading=14, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=body, fontSize=8.5, leading=11, textColor=GREY)
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=20, textColor=NAVY, alignment=TA_LEFT, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, textColor=BLUE, spaceBefore=12, spaceAfter=6)
    bold = ParagraphStyle("bold", parent=body, fontName="Helvetica-Bold")

    level = report["risk_level"]
    lvl_color = LEVEL_COLORS.get(level, GREY)
    kind = {"url": "URL", "email": "Email", "website": "Website"}[report["type"]]
    story = [
        Paragraph("PhishTrace <font color='#2563eb'>Investigation Report</font>", h1),
        _p(f"Report #{report.get('id', '-')} · {kind} investigation · {_fmt_time(report['timestamp'])}", small),
        Spacer(1, 10),
    ]

    # --- Summary box ---
    summary = Table(
        [[Paragraph(f"<font size=28 color='{lvl_color.hexval()}'><b>{report['risk_score']}</b></font>"
                    f"<font size=10 color='#64748b'> / 100</font>", body),
          Paragraph(f"<font size=14 color='{lvl_color.hexval()}'><b>{level.upper()} RISK</b></font><br/>"
                    + ("<font color='#dc2626'><b>Confirmed threat-intelligence match</b></font><br/>" if report["confirmed_threat"] else "")
                    + escape(report["summary"]), body)]],
        colWidths=[38 * mm, None],
    )
    summary.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 1, lvl_color), ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("PADDING", (0, 0), (-1, -1), 10),
    ]))
    story += [summary, Spacer(1, 6)]

    story += [Paragraph("1. Investigated " + kind, h2), _p(report["target"], body)]

    # --- Findings ---
    story.append(Paragraph(f"2. Suspicious Indicators ({len(report['findings'])})", h2))
    if not report["findings"]:
        story.append(_p("No suspicious indicators were detected. This does not guarantee the item is safe.", body))
    for f in report["findings"]:
        color = colors.HexColor("#dc2626") if f["kind"] == "threat_intel" else LEVEL_COLORS.get(
            {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}[f["severity"]], GREY)
        tag = "CONFIRMED THREAT INTEL" if f["kind"] == "threat_intel" else f"{f['severity'].upper()} · +{f['points']} pts"
        rows = [[Paragraph(f"<b>{escape(f['title'])}</b>  <font size=8 color='{color.hexval()}'>[{tag}]</font>", body)],
                [_p(f["explanation"], body)]]
        if f.get("evidence"):
            rows.append([_p("Evidence: " + f["evidence"], small)])
        t = Table(rows, colWidths=[None])
        t.setStyle(TableStyle([("LINEBEFORE", (0, 0), (0, -1), 3, color), ("LEFTPADDING", (0, 0), (-1, -1), 8),
                               ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        story += [KeepTogether(t), Spacer(1, 6)]

    # --- Checks table ---
    story.append(Paragraph("3. Detection Results (all checks)", h2))
    rows = [[_p("Check", bold), _p("Result", bold), _p("Details", bold)]]
    for c in report["checks"]:
        col = STATUS_COLORS.get(c["status"], GREY)
        rows.append([_p(c["name"], small),
                     Paragraph(f"<font color='{col.hexval()}'><b>{c['status'].upper()}</b></font>", small),
                     _p(c["detail"], small)])
    table = Table(rows, colWidths=[52 * mm, 24 * mm, None], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)

    if report.get("notes"):
        story.append(Paragraph("4. Investigation Notes &amp; Limitations", h2))
        for n in report["notes"]:
            story.append(_p("• " + n, body))

    story.append(Paragraph("5. Recommended Actions", h2))
    for r in report["recommendations"]:
        story.append(_p("• " + r, body))

    story += [Spacer(1, 14), _p(
        "Risk scores are produced by transparent rule-based checks plus optional threat-intelligence lookups. "
        "Rule-based indicators are warning signs, not proof. A low score never guarantees safety.", small)]

    doc.build(story)
    return buf.getvalue()
