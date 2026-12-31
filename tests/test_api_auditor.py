"""Suite de pruebas unitarias e integración para auditor-contratos-api-openapi."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from main import main as cli_main
from src.api_auditor import audit_openapi_spec, audit_spec_file, load_openapi_spec
from src.html_report import render_html_report

ROOT = Path(__file__).resolve().parent.parent
LEGACY_SPEC = ROOT / "samples" / "banco_legacy_openapi.yml"
HARDENED_SPEC = ROOT / "samples" / "banco_hardened_openapi.yml"


def test_load_openapi_spec_yaml_and_json(tmp_path: Path) -> None:
    spec = load_openapi_spec(LEGACY_SPEC)
    assert spec["openapi"].startswith("3.")
    assert "/accounts" in spec["paths"]

    json_spec = tmp_path / "mini.json"
    json_spec.write_text(json.dumps(spec), encoding="utf-8")
    loaded_json = load_openapi_spec(json_spec)
    assert loaded_json["info"]["title"] == spec["info"]["title"]


def test_load_openapi_spec_rejects_invalid_extension(tmp_path: Path) -> None:
    bad_file = tmp_path / "spec.txt"
    bad_file.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError, match="Formato no soportado"):
        load_openapi_spec(bad_file)


def test_legacy_spec_triggers_all_owasp_categories() -> None:
    report = audit_spec_file(LEGACY_SPEC)
    expected_categories = ("API1", "API2", "API3", "API4", "API5", "API8", "API9")
    for category in expected_categories:
        assert report["owasp_counts"][category] > 0, f"Faltan hallazgos para {category}"
    assert report["total_findings"] >= 20
    assert report["security_score"] < 50
    assert report["grade"] == "F"


def test_hardened_spec_achieves_perfect_score() -> None:
    report = audit_spec_file(HARDENED_SPEC)
    assert report["total_findings"] == 0
    assert report["security_score"] == 100
    assert report["grade"] == "A"
    assert all(count == 0 for count in report["severity_counts"].values())


def test_cli_min_score_gate_fails_on_legacy(tmp_path: Path) -> None:
    exit_code = cli_main(
        ["--spec", str(LEGACY_SPEC), "--min-score", "80", "--output-dir", str(tmp_path)]
    )
    assert exit_code == 2
    assert (tmp_path / "resumen_api_audit.json").exists()
    assert (tmp_path / "reporte_api_audit.html").exists()


def test_cli_min_score_gate_passes_on_hardened(tmp_path: Path) -> None:
    exit_code = cli_main(
        ["--spec", str(HARDENED_SPEC), "--min-score", "80", "--output-dir", str(tmp_path)]
    )
    assert exit_code == 0
    payload = json.loads((tmp_path / "resumen_api_audit.json").read_text(encoding="utf-8"))
    assert payload["security_score"] == 100


def test_html_report_escapes_xss_payloads() -> None:
    malicious_report = {
        "api_title": "<script>alert('xss')</script>",
        "api_version": "1.0.0",
        "source": "bad<img src=x onerror=alert(1)>.yml",
        "security_score": 40,
        "grade": "F",
        "endpoint_count": 1,
        "total_findings": 1,
        "severity_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        "findings": [
            {
                "severity": "CRITICAL",
                "owasp_category": "API8",
                "rule_id": "TEST-XSS",
                "method": "GET",
                "path": "/<b>test</b>",
                "title": "<svg onload=alert(1)>",
                "detail": "Detalle <script>boom()</script>",
                "remediation": "Escapar <salidas>",
            }
        ],
    }
    html_out = render_html_report(malicious_report)
    assert "<script>" not in html_out
    assert "<svg onload" not in html_out
    assert "&lt;script&gt;" in html_out
    assert "&lt;svg onload=alert(1)&gt;" in html_out


def test_no_assert_statements_in_src_or_main() -> None:
    py_files = list((ROOT / "src").rglob("*.py")) + [ROOT / "main.py"]
    assert py_files, "Deben existir archivos fuente para auditar."
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"Uso prohibido de assert en {py_file}:{node.lineno}"


def test_api3_mass_assignment_and_sensitive_exposure_detected() -> None:
    mini_spec = {
        "openapi": "3.1.0",
        "info": {"title": "Mini", "version": "1.0"},
        "servers": [{"url": "https://api.test.example/v1"}],
        "security": [{"oauth": ["items:write"]}],
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"name": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"passphrase_hash": {"type": "string"}},
                                    }
                                }
                            }
                        },
                        "401": {"description": "unauth"},
                        "403": {"description": "forbidden"},
                        "429": {"description": "rate"},
                    },
                }
            }
        },
    }
    report = audit_openapi_spec(mini_spec, source_label="mini.yml")
    rule_ids = {item["rule_id"] for item in report["findings"]}
    assert "API3-MASS-ASSIGNMENT" in rule_ids
    assert "API3-SENSITIVE-EXPOSURE" in rule_ids
    assert "API4-UNBOUNDED-INPUT" in rule_ids
