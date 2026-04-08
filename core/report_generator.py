"""
Report Generator — Exports scan results to JSON and HTML formats.
"""

import json
import os
from datetime import datetime
from typing import Optional
from core.scan_engine import ScanResult, SeverityLevel


class ReportGenerator:
    """Generates exportable reports from ScanResult objects."""

    SEVERITY_COLORS = {
        SeverityLevel.CRITICAL: "#ff3b3b",
        SeverityLevel.HIGH: "#ff8c00",
        SeverityLevel.MEDIUM: "#ffd700",
        SeverityLevel.LOW: "#00bfff",
        SeverityLevel.INFO: "#aaaaaa",
    }

    def __init__(self, output_dir: str = None):
        if output_dir is None:
            output_dir = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "reports"
            )
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def export_json(self, result: ScanResult) -> str:
        """Export scan result to JSON file. Returns file path."""
        filename = f"pegasus_scan_{result.scan_id}_{self._timestamp()}.json"
        path = os.path.join(self.output_dir, filename)

        data = {
            "tool": "Pegasus Detector",
            "version": "1.0.0",
            "scan_id": result.scan_id,
            "device": {
                "serial": result.device.serial,
                "manufacturer": result.device.manufacturer,
                "model": result.device.model,
                "android_version": result.device.android_version,
                "sdk_version": result.device.sdk_version,
                "build_id": result.device.build_id,
                "is_rooted": result.device.is_rooted,
            },
            "scan": {
                "started_at": result.started_at,
                "completed_at": result.completed_at,
                "status": result.status.value,
                "checks_run": result.checks_run,
                "checks_failed": result.checks_failed,
            },
            "verdict": {
                "overall": result.overall_verdict,
                "severity": result.verdict_severity.value,
                "critical_findings": result.critical_count,
                "high_findings": result.high_count,
                "medium_findings": result.medium_count,
            },
            "findings": [
                {
                    "check": f.check_name,
                    "severity": f.severity.value,
                    "title": f.title,
                    "detail": f.detail,
                    "evidence": f.evidence,
                    "confidence": f.confidence,
                    "recommendation": f.recommendation,
                    "timestamp": f.timestamp,
                    "review_status": f.review_status,
                    "exclude_from_verdict_floor": f.exclude_from_verdict_floor,
                    "ioc": {
                        "value": f.ioc_match.value,
                        "type": f.ioc_match.ioc_type.value,
                        "source": f.ioc_match.source.value,
                        "campaign": f.ioc_match.campaign,
                    } if f.ioc_match else None,
                }
                for f in result.findings
            ],
        }

        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

        return path

    def export_html(self, result: ScanResult) -> str:
        """Export scan result to a self-contained HTML report. Returns file path."""
        filename = f"pegasus_scan_{result.scan_id}_{self._timestamp()}.html"
        path = os.path.join(self.output_dir, filename)

        verdict_color = self.SEVERITY_COLORS.get(result.verdict_severity, "#aaa")
        findings_html = self._build_findings_html(result)
        timeline_html = self._build_timeline_html(result)
        reviewed_safe_html = self._build_reviewed_safe_html(result)

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Pegasus Scan Report — {result.scan_id}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;700;800&display=swap');
  :root {{
    --bg: #0a0a0f;
    --surface: #13131a;
    --border: #1e1e2e;
    --text: #e0e0f0;
    --muted: #555577;
    --critical: #ff3b3b;
    --high: #ff8c00;
    --medium: #ffd700;
    --low: #00bfff;
    --info: #555577;
    --accent: #7c5cfc;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'JetBrains Mono', monospace;
    font-size: 13px; line-height: 1.6; padding: 40px; }}
  .header {{ border-bottom: 1px solid var(--border); padding-bottom: 32px; margin-bottom: 32px; }}
  .header h1 {{ font-family: 'Syne', sans-serif; font-size: 28px; font-weight: 800;
    letter-spacing: -0.5px; color: #fff; }}
  .header .subtitle {{ color: var(--muted); font-size: 11px; margin-top: 4px; }}
  .verdict-banner {{ background: var(--surface); border: 2px solid {verdict_color};
    border-radius: 8px; padding: 24px 32px; margin-bottom: 32px; }}
  .verdict-banner .label {{ font-size: 11px; color: var(--muted); text-transform: uppercase;
    letter-spacing: 2px; }}
  .verdict-banner .verdict {{ font-family: 'Syne', sans-serif; font-size: 36px; font-weight: 800;
    color: {verdict_color}; margin-top: 4px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 16px; margin-bottom: 32px; }}
  .meta-card {{ background: var(--surface); border: 1px solid var(--border);
    border-radius: 6px; padding: 16px; }}
  .meta-card .key {{ font-size: 10px; text-transform: uppercase; letter-spacing: 1.5px;
    color: var(--muted); }}
  .meta-card .val {{ font-size: 14px; font-weight: 700; margin-top: 4px; color: #fff; }}
  .section-title {{ font-family: 'Syne', sans-serif; font-size: 16px; font-weight: 700;
    color: #fff; margin-bottom: 16px; padding-bottom: 8px; border-bottom: 1px solid var(--border); }}
  .finding {{ background: var(--surface); border-left: 3px solid var(--border);
    border-radius: 0 6px 6px 0; padding: 16px 20px; margin-bottom: 12px; }}
  .finding.CRITICAL {{ border-left-color: var(--critical); }}
  .finding.HIGH {{ border-left-color: var(--high); }}
  .finding.MEDIUM {{ border-left-color: var(--medium); }}
  .finding.LOW {{ border-left-color: var(--low); }}
  .finding .f-header {{ display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }}
  .badge {{ font-size: 10px; font-weight: 700; padding: 2px 8px; border-radius: 3px;
    text-transform: uppercase; }}
  .badge.CRITICAL {{ background: var(--critical); color: #000; }}
  .badge.HIGH {{ background: var(--high); color: #000; }}
  .badge.MEDIUM {{ background: var(--medium); color: #000; }}
  .badge.LOW {{ background: var(--low); color: #000; }}
  .f-title {{ font-size: 14px; font-weight: 700; color: #fff; }}
  .f-detail {{ color: #aaa; margin-bottom: 8px; }}
  .f-evidence {{ background: #0a0a0f; border: 1px solid var(--border); border-radius: 4px;
    padding: 8px 12px; font-size: 11px; color: #7c7c9e; white-space: pre-wrap;
    word-break: break-all; max-height: 100px; overflow: auto; }}
  .f-rec {{ margin-top: 8px; font-size: 11px; color: #ffd700; }}
  .finding.safe-review {{ border-left-color: #2e7d32; opacity: 0.95; }}
  .badge.safe {{ background: #2e7d32; color: #fff; }}
  .footer {{ margin-top: 48px; padding-top: 16px; border-top: 1px solid var(--border);
    color: var(--muted); font-size: 11px; }}
</style>
</head>
<body>
<div class="header">
  <h1>⚠ Pegasus Detector — Forensic Report</h1>
  <div class="subtitle">Scan ID: {result.scan_id} &nbsp;|&nbsp;
    Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}</div>
</div>

<div class="verdict-banner">
  <div class="label">Scan Verdict</div>
  <div class="verdict">{result.overall_verdict}</div>
</div>

<div class="meta-grid">
  <div class="meta-card"><div class="key">Device</div>
    <div class="val">{result.device.display_name}</div></div>
  <div class="meta-card"><div class="key">Android Version</div>
    <div class="val">{result.device.android_version}</div></div>
  <div class="meta-card"><div class="key">Build ID</div>
    <div class="val">{result.device.build_id}</div></div>
  <div class="meta-card"><div class="key">Critical Findings</div>
    <div class="val" style="color:var(--critical)">{result.critical_count}</div></div>
  <div class="meta-card"><div class="key">High Findings</div>
    <div class="val" style="color:var(--high)">{result.high_count}</div></div>
  <div class="meta-card"><div class="key">Medium Findings</div>
    <div class="val" style="color:var(--medium)">{result.medium_count}</div></div>
</div>

<div class="section-title">Findings</div>
{findings_html}

<div class="section-title" style="margin-top:40px">Reviewed &amp; safe (allowlisted)</div>
{reviewed_safe_html}

<div class="section-title" style="margin-top:40px">Timeline (chronological)</div>
{timeline_html}

<div class="footer">
  Pegasus Detector v1.0.0 &nbsp;|&nbsp; Open Forensics Project &nbsp;|&nbsp;
  IoC sources: Amnesty International Tech, Citizen Lab, Lookout Security<br>
  <strong>Disclaimer:</strong> A clean result does not guarantee no infection. Pegasus variants
  evolve continuously. This tool detects known indicators only. When in doubt, consult a
  professional digital forensics expert.
</div>
</body>
</html>"""

        with open(path, "w", encoding="utf-8") as f:
            f.write(html)

        return path

    def _build_reviewed_safe_html(self, result: ScanResult) -> str:
        safe = [f for f in result.findings if f.review_status]
        if not safe:
            return '<p style="color:#555577">No allowlisted kernel threads or AOSP daemons recorded.</p>'
        parts = []
        for f in sorted(safe, key=lambda x: (x.review_status or "", x.title)):
            ev = ""
            if f.evidence:
                short = f.evidence[:400] + ("..." if len(f.evidence) > 400 else "")
                ev = f'<div class="f-evidence">{short}</div>'
            parts.append(f"""
<div class="finding safe-review INFO">
  <div class="f-header">
    <span class="badge safe">REVIEWED SAFE</span>
    <span class="badge INFO">{f.review_status or ""}</span>
    <span class="f-title">{f.title}</span>
  </div>
  <div class="f-detail">{f.detail}</div>
  {ev}
</div>""")
        return "\n".join(parts)

    def _build_timeline_html(self, result: ScanResult) -> str:
        timeline_src = [f for f in result.findings if not f.review_status]
        if not timeline_src:
            return '<p style="color:#555577">No findings.</p>'
        ordered = sorted(timeline_src, key=lambda f: f.timestamp or "")
        parts = []
        for f in ordered:
            ts = (f.timestamp or "")[:19].replace("T", " ")
            sev = f.severity.value
            parts.append(f"""
<div class="finding {sev}" style="margin-left:24px;border-left:2px solid var(--border);padding-left:16px;">
  <div class="f-header">
    <span style="color:var(--muted);font-size:11px;">{ts} UTC</span>
    <span class="badge {sev}">{sev}</span>
    <span class="f-title">{f.title}</span>
  </div>
  <div class="f-detail">{f.detail}</div>
</div>""")
        return "\n".join(parts)

    def _build_findings_html(self, result: ScanResult) -> str:
        # Alerts: exclude reviewed-safe and routine INFO summaries (latter appended below).
        substantive = [
            f for f in result.findings
            if f.review_status is None and f.severity != SeverityLevel.INFO
        ]
        info_rows = [
            f for f in result.findings
            if f.review_status is None and f.severity == SeverityLevel.INFO
        ]
        if not substantive and not info_rows:
            return '<p style="color:#555577">No findings in this section (see Reviewed &amp; safe if applicable).</p>'

        parts = []
        for f in substantive:
            sev = f.severity.value
            evidence_html = ""
            if f.evidence:
                short = f.evidence[:500] + ("..." if len(f.evidence) > 500 else "")
                evidence_html = f'<div class="f-evidence">{short}</div>'
            rec_html = ""
            if f.recommendation:
                rec_html = f'<div class="f-rec">→ {f.recommendation}</div>'

            parts.append(f"""
<div class="finding {sev}">
  <div class="f-header">
    <span class="badge {sev}">{sev}</span>
    <span class="f-title">{f.title}</span>
  </div>
  <div class="f-detail">{f.detail}</div>
  {evidence_html}
  {rec_html}
</div>""")

        for f in info_rows:
            parts.append(f"""
<div class="finding INFO">
  <div class="f-header">
    <span class="badge INFO">INFO</span>
    <span class="f-title">{f.title}</span>
  </div>
  <div class="f-detail">{f.detail}</div>
</div>""")

        return "\n".join(parts)

    def _timestamp(self) -> str:
        return datetime.utcnow().strftime("%Y%m%d_%H%M%S")
