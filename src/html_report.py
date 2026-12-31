"""Generación segura de reporte HTML ejecutivo para auditoría de contratos OpenAPI."""

from __future__ import annotations

import html
from typing import Any

SEVERITY_BADGE_COLORS: dict[str, str] = {
    "CRITICAL": "#DC2626",
    "HIGH": "#EA580C",
    "MEDIUM": "#CA8A04",
    "LOW": "#0284C7",
}


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def render_html_report(report: dict[str, Any]) -> str:
    """Renderiza un reporte HTML autocontenido con escape XSS estricto."""
    title = _esc(report.get("api_title", "API Contract Audit"))
    version = _esc(report.get("api_version", "0.0.0"))
    source = _esc(report.get("source", "contract.yml"))
    score = int(report.get("security_score", 0))
    grade = _esc(report.get("grade", "F"))
    endpoints = int(report.get("endpoint_count", 0))
    total_findings = int(report.get("total_findings", 0))
    sev_counts = report.get("severity_counts", {})

    rows_html: list[str] = []
    for item in report.get("findings", []):
        sev = str(item.get("severity", "LOW"))
        badge_bg = SEVERITY_BADGE_COLORS.get(sev, "#475569")
        rows_html.append(
            "<tr>"
            f"<td><span class='badge' style='background:{_esc(badge_bg)}'>{_esc(sev)}</span></td>"
            f"<td><code>{_esc(item.get('owasp_category', ''))}</code></td>"
            f"<td><code>{_esc(item.get('rule_id', ''))}</code></td>"
            f"<td><strong>{_esc(item.get('method', ''))}</strong> <code>{_esc(item.get('path', ''))}</code></td>"
            f"<td>{_esc(item.get('title', ''))}<div class='muted'>{_esc(item.get('detail', ''))}</div></td>"
            f"<td>{_esc(item.get('remediation', ''))}</td>"
            "</tr>"
        )

    table_body = "\n".join(rows_html) if rows_html else (
        "<tr><td colspan='6' style='text-align:center;color:#34D399;padding:1.25rem;'>"
        "0 hallazgos detectados. El contrato cumple todas las reglas OWASP API Top 10 (2023)."
        "</td></tr>"
    )

    score_color = "#10B981" if score >= 80 else ("#F59E0B" if score >= 60 else "#EF4444")

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Auditoría OpenAPI — {title}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0F172A; color:#E2E8F0; margin:0; padding:2rem; }}
  .container {{ max-width:1200px; margin:0 auto; }}
  h1 {{ margin:0 0 .35rem; font-size:1.7rem; color:#F8FAFC; }}
  .subtitle {{ color:#94A3B8; margin-bottom:1.5rem; font-size:.95rem; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(175px, 1fr)); gap:1rem; margin-bottom:1.8rem; }}
  .card {{ background:#1E293B; border:1px solid #334155; border-radius:10px; padding:1rem 1.2rem; }}
  .card .label {{ font-size:.78rem; text-transform:uppercase; color:#94A3B8; letter-spacing:.05em; }}
  .card .val {{ font-size:1.75rem; font-weight:700; margin-top:.25rem; color:#F8FAFC; }}
  table {{ width:100%; border-collapse:collapse; background:#1E293B; border:1px solid #334155; border-radius:10px; overflow:hidden; font-size:.9rem; }}
  th, td {{ padding:.75rem .85rem; text-align:left; border-bottom:1px solid #334155; vertical-align:top; }}
  th {{ background:#0B1220; color:#CBD5E1; font-size:.78rem; text-transform:uppercase; letter-spacing:.04em; }}
  code {{ background:#0F172A; padding:.15rem .35rem; border-radius:4px; color:#93C5FD; font-size:.84rem; }}
  .badge {{ display:inline-block; padding:.2rem .55rem; border-radius:999px; color:#FFF; font-size:.74rem; font-weight:700; }}
  .muted {{ color:#94A3B8; font-size:.82rem; margin-top:.2rem; }}
  footer {{ margin-top:1.5rem; color:#64748B; font-size:.82rem; text-align:center; }}
</style>
</head>
<body>
<div class="container">
  <h1>Auditoría OWASP API Security Top 10 (2023)</h1>
  <div class="subtitle">{title} · Versión {version} · Contrato: <code>{source}</code></div>
  <div class="grid">
    <div class="card"><div class="label">Security Score</div><div class="val" style="color:{score_color}">{score}/100 ({grade})</div></div>
    <div class="card"><div class="label">Endpoints</div><div class="val">{endpoints}</div></div>
    <div class="card"><div class="label">Hallazgos</div><div class="val">{total_findings}</div></div>
    <div class="card"><div class="label">Critical</div><div class="val" style="color:#EF4444">{int(sev_counts.get('CRITICAL', 0))}</div></div>
    <div class="card"><div class="label">High</div><div class="val" style="color:#F97316">{int(sev_counts.get('HIGH', 0))}</div></div>
    <div class="card"><div class="label">Medium / Low</div><div class="val" style="color:#FBBF24">{int(sev_counts.get('MEDIUM', 0)) + int(sev_counts.get('LOW', 0))}</div></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Severidad</th>
        <th>OWASP</th>
        <th>Regla</th>
        <th>Endpoint</th>
        <th>Hallazgo</th>
        <th>Remediación</th>
      </tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
  <footer>Generado por auditor-contratos-api-openapi · Datos 100% sintéticos (Banco Andino Digital)</footer>
</div>
</body>
</html>
"""
