"""Security report generation — PDF / CSV / JSON with SentinelX branding.

PDFs use reportlab with a consistent, professional layout (dark-accent header
band, brand colors, section headings, tables). Reports always state their data
source and generation time. Files are stored under backend/generated_reports/
and served by authenticated, audited download endpoints.
"""
from __future__ import annotations

import csv
import io
import json
import os
from datetime import datetime, timedelta
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (
    Alert, AutomationRun, FileIntegrityRecord, Incident, MonitoredAsset,
    NetworkScan, Report, SecurityEvent, ThreatIndicator,
)

REPORTS_DIR = Path(__file__).resolve().parent.parent.parent / "generated_reports"
REPORTS_DIR.mkdir(exist_ok=True)

# Brand palette
INK = colors.HexColor("#080D16")
CYAN = colors.HexColor("#00E5FF")
GREEN = colors.HexColor("#00D68F")
RED = colors.HexColor("#FF4757")
AMBER = colors.HexColor("#FFB020")
SLATE = colors.HexColor("#8FA3BA")


# ---------------------------------------------------------------- data assembly

def _collect(db: Session, report_type: str, days: int) -> tuple[list[tuple], list[str], str, str]:
    """Return (rows, headers, title, description) for the report type."""
    since = datetime.utcnow() - timedelta(days=days)

    if report_type == "soc_activity":
        events = db.execute(select(SecurityEvent).where(SecurityEvent.timestamp >= since)
                            .order_by(SecurityEvent.timestamp.desc()).limit(1000)).scalars().all()
        rows = [(e.timestamp.strftime("%Y-%m-%d %H:%M:%S"), e.source, e.event_type,
                 e.severity, e.description[:120]) for e in events]
        return (rows, ["Timestamp", "Source", "Event Type", "Severity", "Description"],
                "SOC Activity Report", f"All ingested security events over the last {days} days "
                f"({len(rows)} most recent records).")

    if report_type == "incidents":
        incidents = db.execute(select(Incident).where(Incident.created_at >= since)
                               .order_by(Incident.created_at.desc())).scalars().all()
        rows = [(i.incident_ref, i.title[:60], i.severity, i.status, i.source,
                 i.detected_at.strftime("%Y-%m-%d %H:%M") if i.detected_at else "",
                 i.created_at.strftime("%Y-%m-%d")) for i in incidents]
        return (rows, ["Ref", "Title", "Severity", "Status", "Source", "Detected", "Created"],
                "Security Incident Report", f"All incidents created in the last {days} days.")

    if report_type == "file_integrity":
        fim = db.execute(select(FileIntegrityRecord).where(FileIntegrityRecord.change_type != "baseline",
                                                           FileIntegrityRecord.timestamp >= since)
                         .order_by(FileIntegrityRecord.timestamp.desc()).limit(1000)).scalars().all()
        rows = [(r.timestamp.strftime("%Y-%m-%d %H:%M:%S"), r.change_type, r.file_path[:80],
                 r.sha256_hash[:20] + "…") for r in fim]
        return (rows, ["Timestamp", "Change", "File Path", "SHA-256 (prefix)"],
                "File Integrity Report", f"File modifications detected over the last {days} days.")

    if report_type == "threat_intelligence":
        inds = db.execute(select(ThreatIndicator).where(ThreatIndicator.created_at >= since)
                          .order_by(ThreatIndicator.created_at.desc())).scalars().all()
        rows = [(i.indicator[:60], i.indicator_type, i.reputation, f"{i.risk_score:.0f}",
                 i.source, i.created_at.strftime("%Y-%m-%d")) for i in inds]
        return (rows, ["Indicator", "Type", "Reputation", "Risk", "Source", "Added"],
                "Threat Intelligence Report",
                f"Indicators investigated/recorded in the last {days} days. "
                "Sources marked 'local-analysis' are locally generated assessments, "
                "not third-party intelligence.")

    if report_type == "network_assessment":
        scans = db.execute(select(NetworkScan).order_by(NetworkScan.started_at.desc())
                            .limit(200)).scalars().all()
        rows = []
        for s in scans:
            hosts = (s.result or {}).get("hosts", []) if s.result else []
            host_str = ", ".join(h.get("ip", "") for h in hosts)[:60]
            rows.append((s.started_at.strftime("%Y-%m-%d %H:%M"), s.target, s.scanner,
                         s.status, str(s.ports_found), host_str))
        return (rows, ["Started", "Target", "Scanner", "Status", "Open Ports", "Hosts"],
                "Network Assessment Report",
                "Authorized network assessment history (Red Team module).")

    if report_type == "automation":
        runs = db.execute(select(AutomationRun).where(AutomationRun.started_at >= since)
                          .order_by(AutomationRun.started_at.desc())).scalars().all()
        rows = [(r.started_at.strftime("%Y-%m-%d %H:%M:%S"), str(r.task_id), r.status,
                 f"{r.execution_time:.2f}s", r.trigger, r.triggered_by,
                 (r.error or "")[:60]) for r in runs]
        return (rows, ["Started", "Task ID", "Status", "Duration", "Trigger", "By", "Error"],
                "Automation Execution Report",
                f"Automation workflow executions over the last {days} days.")

    raise ValueError(f"Unknown report type: {report_type}")


def _summary_stats(db: Session, days: int) -> list[tuple[str, str]]:
    since = datetime.utcnow() - timedelta(days=days)
    q = lambda stmt: db.execute(stmt).scalar_one()  # noqa: E731
    return [
        ("Total Events", str(q(select(func.count()).select_from(SecurityEvent)
                              .where(SecurityEvent.timestamp >= since)))),
        ("Open Alerts", str(q(select(func.count()).select_from(Alert)
                             .where(Alert.status == "open")))),
        ("Open Incidents", str(q(select(func.count()).select_from(Incident)
                                .where(Incident.status.in_(["new", "investigating"]))))),
        ("Monitored Assets", str(q(select(func.count()).select_from(MonitoredAsset)))),
        ("Threat Indicators", str(q(select(func.count()).select_from(ThreatIndicator)))),
        ("Report Period", f"last {days} days"),
        ("Generated", datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")),
    ]


# ---------------------------------------------------------------- PDF

def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("TitleX", parent=base["Title"], fontSize=20, textColor=INK,
                                spaceAfter=2, fontName="Helvetica-Bold"),
        "subtitle": ParagraphStyle("SubX", parent=base["Normal"], fontSize=9.5, textColor=SLATE,
                                   leading=13),
        "h2": ParagraphStyle("H2X", parent=base["Heading2"], fontSize=12.5,
                              textColor=INK, spaceBefore=10, spaceAfter=4),
        "cell": ParagraphStyle("CellX", parent=base["BodyText"], fontSize=7.6, leading=9.5,
                               textColor=INK),
    }


def generate_pdf(db: Session, report_type: str, days: int, title_override: str | None) -> tuple[str, str, int]:
    rows, headers, title, desc = _collect(db, report_type, days)
    if title_override:
        title = title_override

    fname = f"sentinelx_{report_type}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    path = REPORTS_DIR / fname
    s = get_settings()

    doc = SimpleDocTemplate(
        str(path), pagesize=A4, leftMargin=14 * mm, rightMargin=14 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm,
        title=title, author=f"{s.app_name} Reporting Engine",
    )
    st = _styles()
    story = []

    # header band
    brand = Table(
        [[Paragraph("<b>SENTINELX</b>", ParagraphStyle("b", textColor=colors.white,
                                                       fontSize=16, fontName="Helvetica-Bold")),
          Paragraph(f"{s.environment.upper()} • generated {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
                    ParagraphStyle("b2", textColor=SLATE, fontSize=8, alignment=2))]],
        colWidths=[95 * mm, 87 * mm],
    )
    brand.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), INK),
        ("SPAN", (0, 0), (0, 0)),
        ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
    ]))
    story.append(brand)
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph(title, st["title"]))
    story.append(Paragraph(f"{desc} — Unified Cybersecurity Intelligence &amp; Operations platform, "
                            f"report ID period: last {days} days.", st["subtitle"]))
    story.append(HRFlowable(width="100%", color=CYAN, thickness=1, spaceBefore=4, spaceAfter=8))

    # summary
    story.append(Paragraph("Executive Summary", st["h2"]))
    stats = _summary_stats(db, days)
    stats_tbl = Table([[Paragraph(f"<b>{k}</b>", st["cell"]), Paragraph(v, st["cell"])] for k, v in stats],
                      colWidths=[42 * mm, 140 * mm])
    stats_tbl.setStyle(TableStyle([
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.HexColor("#F4F7FA"), colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D3DEE8")),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    story.append(stats_tbl)
    story.append(Spacer(1, 4 * mm))

    # data table
    story.append(Paragraph("Detailed Records", st["h2"]))
    if rows:
        data = [headers] + [list(r) for r in rows[:400]]
        colw = _col_widths(len(headers))
        tbl = Table(data, colWidths=colw, repeatRows=1)
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), INK),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 7.2),
            ("FONTSIZE", (0, 1), (-1, -1), 7.0),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F7FA")]),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#C9D4DE")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 2.4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2.4),
        ]))
        story.append(tbl)
    else:
        story.append(Paragraph("No records found for this period.", st["subtitle"]))

    story.append(Spacer(1, 5 * mm))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#D3DEE8"), thickness=0.6))
    story.append(Paragraph(
        "This document was generated automatically by SentinelX. Statistics derive from the platform "
        "database at generation time. Locally generated risk assessments are labelled 'local-analysis' "
        "and are heuristics, not verified external intelligence.",
        st["subtitle"]))

    doc.build(story)
    size = path.stat().st_size
    return str(path), fname, size


def _col_widths(n: int) -> list[float]:
    usable = A4[0] - 28 * mm
    base = usable / n
    return [base] * n


# ---------------------------------------------------------------- CSV / JSON

def generate_csv(db: Session, report_type: str, days: int) -> tuple[str, int]:
    rows, headers, title, _ = _collect(db, report_type, days)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([f"# {title} — generated {datetime.utcnow().isoformat()}Z by SentinelX"])
    writer.writerow(headers)
    for r in rows:
        writer.writerow([str(c) for c in r])
    content = buf.getvalue()
    return content, len(content.encode("utf-8"))


def generate_json_report(db: Session, report_type: str, days: int) -> tuple[str, int]:
    rows, headers, title, desc = _collect(db, report_type, days)
    payload = {
        "platform": "SentinelX",
        "report": title,
        "description": desc,
        "days": days,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "summary": dict(_summary_stats(db, days)),
        "columns": headers,
        "records": [dict(zip(headers, [str(c) for c in r])) for r in rows],
    }
    content = json.dumps(payload, indent=2, default=str)
    return content, len(content.encode("utf-8"))


def create_report(db: Session, report_type: str, fmt: str, days: int,
                  title_override: str | None, user_email: str) -> Report:
    """Create + persist a Report row; content/file depending on format."""
    if fmt == "pdf":
        path, fname, size = generate_pdf(db, report_type, days, title_override)
        rep = Report(report_type=report_type, title=title_override or f"{report_type} report",
                     format="pdf", params={"days": days}, file_path=path, generated_by=user_email)
        db.add(rep)
        db.flush()
        rep_id = rep.id
        db.commit()
        row = db.get(Report, rep_id)
        row.params = {"days": days, "size": size, "file_name": fname}
        db.commit()
        return db.get(Report, rep_id)
    if fmt == "csv":
        content, size = generate_csv(db, report_type, days)
    else:
        content, size = generate_json_report(db, report_type, days)
    rep = Report(report_type=report_type, title=title_override or f"{report_type} report",
                 format=fmt, params={"days": days, "size": size}, content=content,
                 generated_by=user_email)
    db.add(rep)
    db.commit()
    db.refresh(rep)
    return rep
