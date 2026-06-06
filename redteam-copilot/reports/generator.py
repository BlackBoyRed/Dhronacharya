"""
Report Generator — v3.1
Produces four report formats from an AssessmentSession:

  • HTML Technical  — full dark-themed technical report (original)
  • HTML Executive  — concise executive summary with risk narrative
  • PDF Technical   — weasyprint render of the technical HTML
  • PDF Executive   — weasyprint render of the executive HTML
  • JSON            — machine-readable findings dump

Public API:
    generate_html_report(session, output_path=None) -> Path
    generate_executive_report(session, output_path=None) -> Path
    generate_pdf_report(session, output_path=None, report_type="technical") -> Path
    generate_json_report(session, output_path=None) -> Path
    generate_all_reports(session) -> dict[str, Path]
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from datetime import datetime

from jinja2 import Environment, FileSystemLoader, select_autoescape

from config.settings import REPORTS_DIR, SEVERITY_ORDER
from modules.base import AssessmentSession

TEMPLATE_DIR = Path(__file__).parent / "templates"


# ── Jinja2 filter helpers ──────────────────────────────────────────────────────

def _severity_icon(severity: str) -> str:
    return {"critical": "💀", "high": "🔴", "medium": "🟠",
            "low": "🟡", "info": "🔵"}.get(severity.lower(), "⚪")

def _severity_color(severity: str) -> str:
    return {"critical": "#dc2626", "high": "#ea580c", "medium": "#d97706",
            "low": "#2563eb", "info": "#0891b2"}.get(severity.lower(), "#6b7280")

def _cvss_color(score) -> str:
    if score is None: return "#6b7280"
    score = float(score)
    if score >= 9.0: return "#dc2626"
    if score >= 7.0: return "#ea580c"
    if score >= 4.0: return "#d97706"
    if score > 0.0:  return "#2563eb"
    return "#6b7280"

def _cvss_label(score) -> str:
    if score is None: return "N/A"
    score = float(score)
    if score >= 9.0: return "Critical"
    if score >= 7.0: return "High"
    if score >= 4.0: return "Medium"
    if score > 0.0:  return "Low"
    return "None"

def _tactic_color(tactic: str) -> str:
    mapping = {
        "Reconnaissance": "#0891b2",
        "Resource Development": "#0891b2",
        "Initial Access": "#d97706",
        "Execution": "#d97706",
        "Persistence": "#ea580c",
        "Privilege Escalation": "#dc2626",
        "Defense Evasion": "#9333ea",
        "Credential Access": "#dc2626",
        "Discovery": "#2563eb",
        "Lateral Movement": "#ea580c",
        "Collection": "#9333ea",
        "Command and Control": "#dc2626",
        "Exfiltration": "#991b1b",
        "Impact": "#991b1b",
    }
    for key, color in mapping.items():
        if key.lower() in tactic.lower():
            return color
    return "#6b7280"


# ── Jinja2 environment factory ─────────────────────────────────────────────────

def _make_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html"]),
    )
    env.filters["severity_icon"]  = _severity_icon
    env.filters["severity_color"] = _severity_color
    env.filters["cvss_color"]     = _cvss_color
    env.filters["cvss_label"]     = _cvss_label
    env.filters["tactic_color"]   = _tactic_color
    return env


# ── Report context builder ─────────────────────────────────────────────────────

def _build_context(session: AssessmentSession) -> dict:
    sorted_findings = sorted(
        session.findings,
        key=lambda f: SEVERITY_ORDER.index(f.severity.lower())
        if f.severity.lower() in SEVERITY_ORDER else 99,
    )

    counts = session.severity_counts()
    risk_score = (
        counts["critical"] * 10 + counts["high"] * 7 +
        counts["medium"] * 4  + counts["low"] * 1
    )
    if risk_score == 0:
        overall_risk, risk_color = "Informational", "#0891b2"
    elif risk_score < 10:
        overall_risk, risk_color = "Low", "#2563eb"
    elif risk_score < 30:
        overall_risk, risk_color = "Medium", "#d97706"
    elif risk_score < 60:
        overall_risk, risk_color = "High", "#ea580c"
    else:
        overall_risk, risk_color = "Critical", "#dc2626"

    scored   = [f for f in session.findings if f.cvss_score is not None]
    avg_cvss = round(sum(f.cvss_score for f in scored) / len(scored), 1) if scored else None
    max_cvss = max((f.cvss_score for f in scored), default=None)

    # Collect PoC exploit paths if they exist
    exploits: dict[str, str] = {}
    try:
        from config.settings import CONFIG_DIR
        exploits_dir = CONFIG_DIR / "exploits"
        if exploits_dir.exists():
            for p in exploits_dir.rglob("*"):
                if p.suffix in (".py", ".sh"):
                    exploits[p.stem] = str(p)
    except Exception:
        pass

    return dict(
        session=session,
        findings=sorted_findings,
        counts=counts,
        overall_risk=overall_risk,
        risk_color=risk_color,
        risk_score=risk_score,
        ai_findings=[e for e in session.ai_analysis if e.get("phase")],
        attack_chain=session.attack_chain,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        duration=f"{(session.end_time or time.time()) - session.start_time:.0f}s",
        total_findings=len(session.findings),
        avg_cvss=avg_cvss,
        max_cvss=max_cvss,
        cvss_scored_count=len(scored),
        exploits=exploits,
    )


def _output_path(session: AssessmentSession, suffix: str, prefix: str = "report") -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe  = session.target.replace("://", "_").replace("/", "_").replace(":", "_")
    fname = f"{prefix}_{session.module_id}_{safe}_{ts}.{suffix}"
    return REPORTS_DIR / fname


# ── Public API ─────────────────────────────────────────────────────────────────

def generate_html_report(
    session: AssessmentSession,
    output_path: Path | None = None,
) -> Path:
    """Full technical HTML report."""
    env      = _make_env()
    template = env.get_template("report.html")
    html     = template.render(**_build_context(session))

    path = output_path or _output_path(session, "html")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return path


def generate_executive_report(
    session: AssessmentSession,
    output_path: Path | None = None,
) -> Path:
    """Concise executive summary HTML — no raw tool output, no code."""
    env      = _make_env()
    template = env.get_template("executive_report.html")
    html     = template.render(**_build_context(session))

    path = output_path or _output_path(session, "html", prefix="executive")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return path


def generate_pdf_report(
    session: AssessmentSession,
    output_path: Path | None = None,
    report_type: str = "technical",   # "technical" | "executive"
) -> Path:
    """
    Render HTML report to PDF via weasyprint.
    Falls back gracefully if weasyprint is not installed.
    """
    try:
        from weasyprint import HTML as WP_HTML, CSS
    except ImportError:
        raise RuntimeError(
            "weasyprint is not installed. Run: pip3 install weasyprint"
        )

    # Generate the HTML source first
    if report_type == "executive":
        html_path = generate_executive_report(session)
        prefix    = "executive_pdf"
    else:
        html_path = generate_html_report(session)
        prefix    = "report_pdf"

    path = output_path or _output_path(session, "pdf", prefix=prefix)
    path.parent.mkdir(parents=True, exist_ok=True)

    # Extra CSS tweaks for print rendering
    print_css = CSS(string="""
        @page { margin: 1.5cm; size: A4; }
        body  { font-size: 12px !important; }
        .cover { min-height: auto !important; padding: 40px !important; }
        pre, code { white-space: pre-wrap !important; }
    """)

    WP_HTML(filename=str(html_path)).write_pdf(
        str(path), stylesheets=[print_css]
    )
    return path


def generate_json_report(
    session: AssessmentSession,
    output_path: Path | None = None,
) -> Path:
    """Machine-readable JSON dump."""
    path = output_path or _output_path(session, "json")

    ctx  = _build_context(session)
    data = {
        "metadata": {
            "module":           session.module_id,
            "target":           session.target,
            "scope":            session.scope,
            "start_time":       datetime.fromtimestamp(session.start_time).isoformat(),
            "end_time":         datetime.fromtimestamp(session.end_time or time.time()).isoformat(),
            "duration_seconds": (session.end_time or time.time()) - session.start_time,
            "total_findings":   ctx["total_findings"],
            "severity_counts":  ctx["counts"],
            "overall_risk":     ctx["overall_risk"],
            "risk_score":       ctx["risk_score"],
            "avg_cvss":         ctx["avg_cvss"],
            "max_cvss":         ctx["max_cvss"],
        },
        "findings": [
            {
                "title":          f.title,
                "severity":       f.severity,
                "description":    f.description,
                "evidence":       f.evidence,
                "recommendation": f.recommendation,
                "cvss_score":     f.cvss_score,
                "cvss_vector":    getattr(f, "cvss_vector", None),
                "cvss_rationale": getattr(f, "cvss_rationale", None),
                "cve":            f.cve,
                "tags":           f.tags,
                "tool":           f.tool,
            }
            for f in session.findings
        ],
        "attack_chain": session.attack_chain,
        "ai_analysis":  session.ai_analysis,
        "notes":        session.notes,
    }

    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def generate_all_reports(session: AssessmentSession) -> dict[str, Path]:
    """
    Generate all four formats in one call.
    Returns dict: { "html_technical", "html_executive", "pdf_technical",
                    "pdf_executive", "json" } → Path
    Skips PDF silently if weasyprint is unavailable.
    """
    paths: dict[str, Path] = {}
    paths["html_technical"] = generate_html_report(session)
    paths["html_executive"] = generate_executive_report(session)
    paths["json"]           = generate_json_report(session)

    for kind in ("technical", "executive"):
        try:
            paths[f"pdf_{kind}"] = generate_pdf_report(session, report_type=kind)
        except RuntimeError:
            pass   # weasyprint not installed — skip silently
        except Exception:
            pass

    return paths
