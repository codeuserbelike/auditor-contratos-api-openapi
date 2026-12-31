# Auditor de Contratos API OpenAPI 3.1 (OWASP API Security Top 10 — 2023)

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![OpenAPI](https://img.shields.io/badge/OpenAPI-3.1.0-6BA539?logo=openapiinitiative&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-API%20Top%2010%20(2023)-DC2626)
![CI](https://img.shields.io/badge/CI%20Gate-Bandit%20%2B%20Pytest-10B981)
![License](https://img.shields.io/badge/License-MIT-0EA5E9)

Auditor estático **DevSecOps shift-left** para contratos **OpenAPI 3.x (YAML/JSON)** mapeado a **OWASP API Security Top 10 (2023)**. Permite detectar fallas críticas de diseño de API antes del despliegue y actuar como **CI/CD Quality Gate** devolviendo código de salida `2` cuando un contrato no supera el puntaje mínimo (`--min-score`).

> **Nota sobre datos sintéticos:** Todos los contratos y entidades pertenecen al banco ficticio **Banco Andino Digital** con dominios `.example`. No contiene datos personales reales ni marcas de terceros.

---

## Resultados Verificados (Legacy vs Hardened)

| Métrica | API Legacy (`v1.0-legacy`) | API Hardened (`v2.0`) |
| :--- | :---: | :---: |
| **Versión OpenAPI** | `3.1.0` | `3.1.0` |
| **Endpoints auditados** | `13` | `10` |
| **Hallazgos totales** | `70` | `0` |
| **Penalización acumulada** | `422` pts | `0` pts |
| **API Security Score** | **`0/100` (Grado `F`)** | **`100/100` (Grado `A`)** |
| **Estado CI Gate (`--min-score 80`)** | FAIL (`exit 2`) | PASS (`exit 0`) |

### Hallazgos por Categoría OWASP API Top 10 (2023)

| Categoría | Enfoque | Legacy | Hardened |
| :--- | :--- | :---: | :---: |
| `API1` | Broken Object Level Authorization (BOLA) | `6` | `0` |
| `API2` | Broken Authentication | `16` | `0` |
| `API3` | Broken Object Property Level Authorization (BOPLA) | `7` | `0` |
| `API4` | Unrestricted Resource Consumption | `17` | `0` |
| `API5` | Broken Function Level Authorization (BFLA) | `3` | `0` |
| `API8` | Security Misconfiguration | `18` | `0` |
| `API9` | Improper Inventory Management | `3` | `0` |

### Distribución por Severidad (API Legacy)

| Severidad | Peso | Hallazgos | Porcentaje |
| :--- | :---: | :---: | :---: |
| `CRITICAL` | `-12` pts | `16` | `22.9%` |
| `HIGH` | `-7` pts | `22` | `31.4%` |
| `MEDIUM` | `-4` pts | `6` | `8.6%` |
| `LOW` | `-2` pts | `26` | `37.1%` |

---

## Visualizaciones

### 1. Hallazgos por Categoría OWASP API Top 10 (2023)
![Hallazgos por categoría OWASP API](./docs/img/01_hallazgos_por_owasp_api.png)

### 2. Distribución por Severidad — API Legacy
![Distribución por severidad OpenAPI](./docs/img/02_severidad_hallazgos_openapi.png)

### 3. Puntaje de Seguridad: Legacy vs Hardened con Umbral CI Gate
![Score de seguridad Legacy vs Hardened](./docs/img/03_score_seguridad_legacy_vs_hardened.png)

---

## Reglas Declarativas Implementadas

| Regla | Categoría | Severidad | Qué detecta |
| :--- | :---: | :---: | :--- |
| `API1-BOLA-GUARD` | `API1` | `CRITICAL` | Rutas con `{id}`/`{account_id}`/`{transfer_id}` sin `security` scopes o sin verificación de ownership documentada. |
| `API2-GLOBAL-SEC` | `API2` | `HIGH` | Ausencia de política global `security` en el contrato. |
| `API2-QUERY-CRED` | `API2` | `CRITICAL` | Credenciales enviadas por query string (`in: query`). |
| `API2-BASIC-AUTH` | `API2` | `HIGH` | Esquemas `http` con `scheme: basic`. |
| `API2-NO-AUTH` | `API2` | `HIGH` | Operaciones individuales sin autenticación efectiva. |
| `API3-MASS-ASSIGNMENT` | `API3` | `HIGH` | `requestBody` objeto sin `additionalProperties: false`. |
| `API3-SENSITIVE-EXPOSURE` | `API3` | `CRITICAL` | Propiedades sensibles expuestas en respuestas (`passphrase_hash`, `client_credential`, `recovery_phrase`, `session_digest`, `tax_identifier`, etc.). |
| `API4-NO-PAGINATION` | `API4` | `HIGH` | Colecciones `GET` que devuelven arreglos sin `limit`/`page_size`/`cursor`. |
| `API4-UNBOUNDED-INPUT` | `API4` | `MEDIUM` | Campos `string` sin `maxLength` o numéricos sin `maximum`. |
| `API4-NO-RATE-LIMIT` | `API4` | `LOW` | Ausencia de respuesta HTTP `429` documentada. |
| `API5-BFLA-ADMIN` | `API5` | `CRITICAL` | Operaciones `DELETE` o rutas `/admin/` sin scope `admin:*` explícito. |
| `API8-INSECURE-HTTP` | `API8` | `CRITICAL` | URLs de servidor usando `http://` sin TLS. |
| `API8-CORS-WILDCARD` / `API8-RESP-CORS-STAR` | `API8` | `MEDIUM` | Políticas o cabeceras CORS con comodín `*`. |
| `API8-VERBOSE-ERROR` | `API8` | `MEDIUM` | Respuestas `500` con `stack_trace`, `sql_query` o `debug_info`. |
| `API8-MISSING-AUTH-RESP` | `API8` | `LOW` | Falta documentación estándar de respuestas `401`/`403`. |
| `API9-SHADOW-INVENTORY` | `API9` | `HIGH`/`MEDIUM` | Rutas `deprecated: true` o entornos `/v0/`, `/beta/`, `/debug/`. |

---

## Estructura del Proyecto

```text
auditor-contratos-api-openapi/
├── .github/
│   ├── dependabot.yml
│   └── workflows/ci.yml
├── docs/img/
│   ├── 01_hallazgos_por_owasp_api.png
│   ├── 02_severidad_hallazgos_openapi.png
│   └── 03_score_seguridad_legacy_vs_hardened.png
├── reports/
│   └── resumen_api_audit.json        # Reporte estructurado versionado
├── samples/
│   ├── banco_legacy_openapi.yml      # Contrato vulnerable sintético
│   └── banco_hardened_openapi.yml    # Contrato endurecido (Score 100/A)
├── src/
│   ├── __init__.py
│   ├── api_auditor.py                # Motor de auditoría OWASP API Top 10
│   ├── charts.py                     # Generación de 3 gráficos dark-theme
│   └── html_report.py                # Reporte HTML autocontenido (escape XSS)
├── tests/
│   └── test_api_auditor.py           # 9 pruebas unitarias e integración
├── GUIA_APRENDIZAJE.md
├── LICENSE
├── main.py                           # CLI y modo comparativo
├── README.md
└── requirements.txt
```

---

## Uso Rápido

### 1. Modo comparativo (genera JSON, HTML y 3 gráficos PNG)
```bash
python main.py
```

### 2. Modo CI/CD Gate sobre un contrato específico
```bash
# Falla con código de salida 2 si el puntaje es menor a 80
python main.py --spec samples/banco_legacy_openapi.yml --min-score 80

# Aprueba con código de salida 0
python main.py --spec samples/banco_hardened_openapi.yml --min-score 80
```

### 3. Pruebas automatizadas y escaneo estático
```bash
python -m pytest -v
bandit -r src main.py -ll
```

## Prácticas de Seguridad Aplicadas
- Deserialización YAML estrictamente segura mediante `yaml.safe_load`.
- Escape XSS explícito con `html.escape(..., quote=True)` en la generación del reporte HTML.
- Cero uso de sentencias `assert` en código productivo (`src/` y `main.py`).
- Pipeline de CI con `permissions: contents: read`, análisis `bandit` y `pytest`.
- Pruebas unitarias verificadas: **9/9 aprobadas**.

## Licencia
MIT — Copyright (c) 2026 Orlando Mo Chen.
