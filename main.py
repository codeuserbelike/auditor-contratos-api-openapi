"""CLI y punto de entrada principal para auditoría de contratos OpenAPI 3.x."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from src.api_auditor import audit_spec_file
from src.charts import generate_audit_charts
from src.html_report import render_html_report

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_LEGACY_SPEC = PROJECT_ROOT / "samples" / "banco_legacy_openapi.yml"
DEFAULT_HARDENED_SPEC = PROJECT_ROOT / "samples" / "banco_hardened_openapi.yml"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "reports"
DEFAULT_CHARTS_DIR = PROJECT_ROOT / "docs" / "img"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Auditor estático OWASP API Security Top 10 (2023) para contratos OpenAPI 3.x."
    )
    parser.add_argument(
        "--spec",
        type=Path,
        default=None,
        help="Ruta al contrato OpenAPI (.yml/.yaml/.json) para auditar en modo CI/CD.",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Umbral mínimo de Security Score [0..100]; devuelve código de salida 2 si no se cumple.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directorio de salida para reportes JSON y HTML.",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=DEFAULT_CHARTS_DIR,
        help="Directorio de salida para gráficos PNG en modo comparativo.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    out_dir: Path = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    # Modo auditoría de un contrato específico (ideal para CI/CD gate)
    if args.spec is not None:
        report = audit_spec_file(args.spec)
        json_path = out_dir / "resumen_api_audit.json"
        html_path = out_dir / "reporte_api_audit.html"
        json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        html_path.write_text(render_html_report(report), encoding="utf-8")

        print(
            f"[AUDITOR] {report['source']} | Endpoints: {report['endpoint_count']} | "
            f"Hallazgos: {report['total_findings']} | Score: {report['security_score']}/100 ({report['grade']})"
        )
        if args.min_score is not None and report["security_score"] < args.min_score:
            print(
                f"[CI GATE FAIL] Score {report['security_score']} < mínimo requerido {args.min_score}",
                file=sys.stderr,
            )
            return 2
        return 0

    # Modo completo comparativo (Legacy vs Hardened) para portafolio y documentación
    legacy_report = audit_spec_file(DEFAULT_LEGACY_SPEC)
    hardened_report = audit_spec_file(DEFAULT_HARDENED_SPEC)

    summary_payload = {
        "benchmark": "Banco Andino Digital — Comparativa OWASP API Top 10 (2023)",
        "ci_gate_threshold": args.min_score if args.min_score is not None else 80,
        "legacy": legacy_report,
        "hardened": hardened_report,
    }
    json_path = out_dir / "resumen_api_audit.json"
    html_path = out_dir / "reporte_api_audit.html"
    json_path.write_text(json.dumps(summary_payload, indent=2, ensure_ascii=False), encoding="utf-8")
    html_path.write_text(render_html_report(legacy_report), encoding="utf-8")

    charts = generate_audit_charts(
        legacy_report,
        hardened_report,
        args.charts_dir,
        min_score_gate=int(summary_payload["ci_gate_threshold"]),
    )

    print(
        f"[LEGACY]   Endpoints: {legacy_report['endpoint_count']} | "
        f"Hallazgos: {legacy_report['total_findings']} | "
        f"Score: {legacy_report['security_score']}/100 ({legacy_report['grade']})"
    )
    print(
        f"[HARDENED] Endpoints: {hardened_report['endpoint_count']} | "
        f"Hallazgos: {hardened_report['total_findings']} | "
        f"Score: {hardened_report['security_score']}/100 ({hardened_report['grade']})"
    )
    print(f"[REPORTES] JSON: {json_path} | HTML: {html_path}")
    print(f"[GRÁFICOS] {', '.join(str(p.name) for p in charts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
