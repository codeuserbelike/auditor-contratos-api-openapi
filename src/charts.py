"""Generación de gráficos ejecutivos dark-theme en alta resolución para auditoría OpenAPI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

BG_COLOR = "#0F172A"
PANEL_COLOR = "#1E293B"
GRID_COLOR = "#334155"
TEXT_COLOR = "#F1F5F9"
MUTED_COLOR = "#94A3B8"

CATEGORY_LABELS: dict[str, str] = {
    "API1": "API1\nBOLA",
    "API2": "API2\nAuth",
    "API3": "API3\nBOPLA",
    "API4": "API4\nConsumo",
    "API5": "API5\nBFLA",
    "API8": "API8\nMisconfig",
    "API9": "API9\nInventario",
}

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#EF4444",
    "HIGH": "#F97316",
    "MEDIUM": "#EAB308",
    "LOW": "#38BDF8",
}


def _apply_dark_style(ax: plt.Axes, fig: plt.Figure) -> None:
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=10)
    ax.xaxis.label.set_color(TEXT_COLOR)
    ax.yaxis.label.set_color(TEXT_COLOR)
    ax.title.set_color(TEXT_COLOR)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color(GRID_COLOR)


def generate_audit_charts(
    legacy_report: dict[str, Any],
    hardened_report: dict[str, Any],
    output_dir: Path | str,
    min_score_gate: int = 80,
) -> list[Path]:
    """Genera los 3 gráficos PNG de auditoría OWASP API Top 10 (2023)."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    categories = list(CATEGORY_LABELS.keys())
    labels = [CATEGORY_LABELS[cat] for cat in categories]
    legacy_vals = [int(legacy_report["owasp_counts"].get(cat, 0)) for cat in categories]
    hardened_vals = [int(hardened_report["owasp_counts"].get(cat, 0)) for cat in categories]

    # Gráfico 1: Hallazgos por categoría OWASP API (Legacy vs Hardened)
    fig, ax = plt.subplots(figsize=(10.5, 5.6), dpi=160)
    _apply_dark_style(ax, fig)
    x = np.arange(len(categories))
    width = 0.36
    bars_legacy = ax.bar(x - width / 2, legacy_vals, width, label="API Legacy (v1.0)", color="#F43F5E", edgecolor="none")
    bars_hardened = ax.bar(x + width / 2, hardened_vals, width, label="API Hardened (v2.0)", color="#10B981", edgecolor="none")

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Número de hallazgos", fontsize=11, labelpad=8)
    ax.set_title("Hallazgos por Categoría OWASP API Top 10 (2023)", fontsize=14, fontweight="bold", pad=16)
    ax.grid(axis="y", color=GRID_COLOR, linestyle="--", alpha=0.55)
    ax.set_axisbelow(True)
    max_y = max(legacy_vals + hardened_vals + [1])
    ax.set_ylim(0, max_y * 1.24)
    ax.legend(facecolor=PANEL_COLOR, edgecolor=GRID_COLOR, labelcolor=TEXT_COLOR, loc="upper right", fontsize=10)

    for bars in (bars_legacy, bars_hardened):
        for bar in bars:
            height = int(bar.get_height())
            ax.annotate(
                f"{height}",
                xy=(bar.get_x() + bar.get_width() / 2, height),
                xytext=(0, 5),
                textcoords="offset points",
                ha="center",
                va="bottom",
                color=TEXT_COLOR,
                fontsize=9.5,
                fontweight="bold",
            )

    fig.tight_layout(pad=1.6)
    chart1 = out_path / "01_hallazgos_por_owasp_api.png"
    fig.savefig(chart1, facecolor=BG_COLOR, dpi=160)
    plt.close(fig)
    generated.append(chart1)

    # Gráfico 2: Distribución de severidad en la API Legacy
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    sev_vals = [int(legacy_report["severity_counts"].get(sev, 0)) for sev in sev_order]
    sev_colors = [SEVERITY_COLORS[sev] for sev in sev_order]

    fig, ax = plt.subplots(figsize=(9.2, 5.2), dpi=160)
    _apply_dark_style(ax, fig)
    y_pos = np.arange(len(sev_order))
    bars_sev = ax.barh(y_pos, sev_vals, height=0.56, color=sev_colors, edgecolor="none")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(sev_order, fontsize=11, fontweight="bold")
    ax.invert_yaxis()
    ax.set_xlabel("Cantidad de hallazgos", fontsize=11, labelpad=8)
    ax.set_title("Distribución por Severidad — Banco Andino Legacy API", fontsize=14, fontweight="bold", pad=16)
    ax.grid(axis="x", color=GRID_COLOR, linestyle="--", alpha=0.55)
    ax.set_axisbelow(True)
    max_sev = max(sev_vals + [1])
    ax.set_xlim(0, max_sev * 1.24)

    total_legacy = max(sum(sev_vals), 1)
    for bar, val in zip(bars_sev, sev_vals):
        pct = (val / total_legacy) * 100
        ax.annotate(
            f"{val} ({pct:.1f}%)",
            xy=(val, bar.get_y() + bar.get_height() / 2),
            xytext=(8, 0),
            textcoords="offset points",
            ha="left",
            va="center",
            color=TEXT_COLOR,
            fontsize=10,
            fontweight="bold",
        )

    fig.tight_layout(pad=1.6)
    chart2 = out_path / "02_severidad_hallazgos_openapi.png"
    fig.savefig(chart2, facecolor=BG_COLOR, dpi=160)
    plt.close(fig)
    generated.append(chart2)

    # Gráfico 3: Score de Seguridad Legacy vs Hardened con umbral CI
    fig, ax = plt.subplots(figsize=(8.6, 5.4), dpi=160)
    _apply_dark_style(ax, fig)
    spec_names = ["API Legacy\n(v1.0-legacy)", "API Hardened\n(v2.0)"]
    scores = [int(legacy_report["security_score"]), int(hardened_report["security_score"])]
    grades = [str(legacy_report["grade"]), str(hardened_report["grade"])]
    bar_colors = ["#EF4444", "#10B981"]

    bars_score = ax.bar(spec_names, scores, width=0.44, color=bar_colors, edgecolor="none")
    ax.axhline(min_score_gate, color="#FBBF24", linestyle="--", linewidth=2.2, label=f"Umbral CI Gate ({min_score_gate}/100)")
    ax.set_ylim(0, 118)
    ax.set_ylabel("API Security Score (0–100)", fontsize=11, labelpad=8)
    ax.set_title("Puntaje de Seguridad OpenAPI: Legacy vs Hardened", fontsize=14, fontweight="bold", pad=16)
    ax.grid(axis="y", color=GRID_COLOR, linestyle="--", alpha=0.55)
    ax.set_axisbelow(True)
    ax.legend(facecolor=PANEL_COLOR, edgecolor=GRID_COLOR, labelcolor=TEXT_COLOR, loc="upper left", fontsize=10)

    for bar, score, grade in zip(bars_score, scores, grades):
        ax.annotate(
            f"{score}/100 (Grado {grade})",
            xy=(bar.get_x() + bar.get_width() / 2, score),
            xytext=(0, 7),
            textcoords="offset points",
            ha="center",
            va="bottom",
            color=TEXT_COLOR,
            fontsize=11,
            fontweight="bold",
        )

    fig.tight_layout(pad=1.6)
    chart3 = out_path / "03_score_seguridad_legacy_vs_hardened.png"
    fig.savefig(chart3, facecolor=BG_COLOR, dpi=160)
    plt.close(fig)
    generated.append(chart3)

    return generated
