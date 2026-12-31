"""Motor declarativo de auditoría OpenAPI 3.x mapeado a OWASP API Top 10 (2023)."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 12,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 2,
}

SENSITIVE_RESPONSE_PROPERTIES: tuple[str, ...] = (
    "passphrase_hash",
    "client_credential",
    "recovery_phrase",
    "session_digest",
    "internal_risk_score",
    "tax_identifier",
    "raw_card_number",
    "bearer_credential",
)

VERBOSE_ERROR_FIELDS: tuple[str, ...] = (
    "stack_trace",
    "stacktrace",
    "sql_query",
    "traceback",
    "debug_info",
    "exception",
)

OWNERSHIP_KEYWORDS: tuple[str, ...] = (
    "ownership",
    "owner",
    "propiedad",
    "titular",
    "propio",
    "propia",
    "subject claim",
)

PAGINATION_PARAM_NAMES: tuple[str, ...] = (
    "limit",
    "page_size",
    "pagesize",
    "per_page",
    "cursor",
)

SHADOW_ROUTE_SEGMENTS: tuple[str, ...] = ("/v0/", "/beta/", "/debug/", "/internal/", "/tmp/")

OBJECT_PARAM_PATTERN = re.compile(r"\{(id|account_id|transfer_id|customer_id|order_id|user_id)\}")


@dataclass(frozen=True)
class Finding:
    """Hallazgo individual detectado sobre un contrato OpenAPI."""

    rule_id: str
    owasp_category: str
    severity: str
    method: str
    path: str
    title: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def load_openapi_spec(spec_path: Path | str) -> dict[str, Any]:
    """Carga de forma segura una especificación OpenAPI en formato YAML o JSON."""
    path = Path(spec_path)
    if not path.exists():
        raise FileNotFoundError(f"No existe el archivo de contrato: {path}")

    raw_text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()

    if suffix == ".json":
        parsed = json.loads(raw_text)
    elif suffix in (".yml", ".yaml"):
        parsed = yaml.safe_load(raw_text)
    else:
        raise ValueError(f"Formato no soportado ({suffix}). Use .yml, .yaml o .json.")

    if not isinstance(parsed, dict) or "openapi" not in parsed or "paths" not in parsed:
        raise ValueError("El archivo no parece ser un contrato OpenAPI 3.x válido (faltan 'openapi' o 'paths').")

    return parsed


def _resolve_ref(spec: dict[str, Any], node: Any, depth: int = 0) -> dict[str, Any]:
    """Resuelve referencias internas '$ref' de forma segura y acotada."""
    if not isinstance(node, dict) or depth > 6:
        return {}
    ref = node.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return node

    current: Any = spec
    for part in ref[2:].split("/"):
        if not isinstance(current, dict) or part not in current:
            return {}
        current = current[part]
    return _resolve_ref(spec, current, depth + 1)


def _extract_scopes(security_reqs: list[Any]) -> list[str]:
    """Extrae la lista plana de scopes OAuth2/seguridad de una operación o contrato."""
    scopes: list[str] = []
    for entry in security_reqs:
        if isinstance(entry, dict):
            for vals in entry.values():
                if isinstance(vals, list):
                    scopes.extend(str(item) for item in vals)
    return scopes


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def _collect_schema_properties(spec: dict[str, Any], schema: Any) -> dict[str, Any]:
    resolved = _resolve_ref(spec, schema)
    props: dict[str, Any] = {}
    if isinstance(resolved.get("properties"), dict):
        props.update(resolved["properties"])
    if resolved.get("type") == "array" and isinstance(resolved.get("items"), dict):
        props.update(_collect_schema_properties(spec, resolved["items"]))
    return props


def _has_bounded_fields(spec: dict[str, Any], schema: Any) -> bool:
    """Verifica si los campos string/number de un request schema tienen cotas."""
    resolved = _resolve_ref(spec, schema)
    props = resolved.get("properties")
    if not isinstance(props, dict) or not props:
        return True
    for field_def in props.values():
        field_resolved = _resolve_ref(spec, field_def)
        ftype = field_resolved.get("type")
        if ftype == "string" and "maxLength" not in field_resolved:
            return False
        if ftype in ("number", "integer") and "maximum" not in field_resolved:
            return False
    return True


def _check_global_rules(spec: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    global_security = spec.get("security")
    if not isinstance(global_security, list) or not global_security:
        findings.append(
            Finding(
                rule_id="API2-GLOBAL-SEC",
                owasp_category="API2",
                severity="HIGH",
                method="SPEC",
                path="/",
                title="Contrato sin política global de seguridad",
                detail="No existe bloque 'security' global que proteja por defecto todas las operaciones.",
                remediation="Definir 'security' global con OAuth 2.1 / bearer credential de mínimo privilegio.",
            )
        )

    # API2: Security schemes inseguros (query string o HTTP basic)
    schemes = spec.get("components", {}).get("securitySchemes", {})
    if isinstance(schemes, dict):
        for scheme_name, scheme_def in schemes.items():
            if not isinstance(scheme_def, dict):
                continue
            if scheme_def.get("type") == "apiKey" and scheme_def.get("in") == "query":
                findings.append(
                    Finding(
                        rule_id="API2-QUERY-CRED",
                        owasp_category="API2",
                        severity="CRITICAL",
                        method="SPEC",
                        path=f"/components/securitySchemes/{scheme_name}",
                        title="Credencial transmitida por query string",
                        detail=f"El esquema '{scheme_name}' expone credenciales en la URL (logs, proxies e historial).",
                        remediation="Migrar a encabezado Authorization con OAuth 2.1 / bearer credential.",
                    )
                )
            if scheme_def.get("type") == "http" and str(scheme_def.get("scheme", "")).lower() == "basic":
                findings.append(
                    Finding(
                        rule_id="API2-BASIC-AUTH",
                        owasp_category="API2",
                        severity="HIGH",
                        method="SPEC",
                        path=f"/components/securitySchemes/{scheme_name}",
                        title="Uso de autenticación HTTP Basic",
                        detail=f"El esquema '{scheme_name}' usa autenticación básica sin scopes ni expiración granular.",
                        remediation="Reemplazar por OAuth 2.1 / OpenID Connect con scopes específicos.",
                    )
                )

    # API8: Servidores sin TLS (http://)
    servers = spec.get("servers", [])
    if isinstance(servers, list):
        for server in servers:
            if not isinstance(server, dict):
                continue
            url = str(server.get("url", "")).strip()
            if url.lower().startswith("http://"):
                findings.append(
                    Finding(
                        rule_id="API8-INSECURE-HTTP",
                        owasp_category="API8",
                        severity="CRITICAL",
                        method="SPEC",
                        path=url,
                        title="Servidor publicado sobre HTTP sin cifrado",
                        detail=f"La URL '{url}' permite tráfico en texto plano susceptible a interceptación MitM.",
                        remediation="Usar exclusivamente HTTPS con TLS 1.2/1.3 obligatorio y HSTS.",
                    )
                )

    # API8: Política CORS comodín global
    cors_policy = spec.get("x-cors-policy")
    if isinstance(cors_policy, dict) and str(cors_policy.get("allow-origin", "")).strip() == "*":
        findings.append(
            Finding(
                rule_id="API8-CORS-WILDCARD",
                owasp_category="API8",
                severity="MEDIUM",
                method="SPEC",
                path="/x-cors-policy",
                title="Política CORS comodín (*)",
                detail="La cabecera Access-Control-Allow-Origin permite cualquier origen externo.",
                remediation="Restringir orígenes permitidos a dominios explícitos de confianza.",
            )
        )

    return findings


def _check_operation_rules(
    spec: dict[str, Any],
    path: str,
    method: str,
    operation: dict[str, Any],
    global_security: list[Any],
) -> list[Finding]:
    findings: list[Finding] = []
    method_upper = method.upper()
    effective_security = operation.get("security", global_security)
    has_security = isinstance(effective_security, list) and len(effective_security) > 0
    scopes = _extract_scopes(effective_security) if has_security else []
    description = str(operation.get("description", "")).lower()
    parameters = operation.get("parameters", [])
    if not isinstance(parameters, list):
        parameters = []
    responses = operation.get("responses", {})
    if not isinstance(responses, dict):
        responses = {}

    # API1: BOLA — rutas con identificador de objeto sin scopes o sin control de ownership documentado
    if OBJECT_PARAM_PATTERN.search(path):
        has_ownership_doc = any(word in description for word in OWNERSHIP_KEYWORDS)
        if not has_security or not has_ownership_doc:
            findings.append(
                Finding(
                    rule_id="API1-BOLA-GUARD",
                    owasp_category="API1",
                    severity="CRITICAL",
                    method=method_upper,
                    path=path,
                    title="Riesgo BOLA en identificador de objeto",
                    detail="La operación recibe un identificador directo sin security scopes o sin verificación de ownership documentada.",
                    remediation="Exigir scopes explícitos y validar en backend que el recurso pertenezca al sujeto autenticado.",
                )
            )

    # API2: Operación sin autenticación declarada
    if not has_security:
        findings.append(
            Finding(
                rule_id="API2-NO-AUTH",
                owasp_category="API2",
                severity="HIGH",
                method=method_upper,
                path=path,
                title="Operación sin esquema de autenticación",
                detail="El endpoint no hereda ni define un bloque 'security' válido.",
                remediation="Asociar el esquema OAuth 2.1 con scopes de mínimo privilegio.",
            )
        )

    # API3: Request schemas sin additionalProperties: false (mass assignment)
    req_body = operation.get("requestBody")
    if isinstance(req_body, dict):
        content = req_body.get("content", {})
        if isinstance(content, dict):
            json_media = content.get("application/json", {})
            if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                req_schema = _resolve_ref(spec, json_media["schema"])
                if req_schema.get("type") == "object" and req_schema.get("additionalProperties") is not False:
                    findings.append(
                        Finding(
                            rule_id="API3-MASS-ASSIGNMENT",
                            owasp_category="API3",
                            severity="HIGH",
                            method=method_upper,
                            path=path,
                            title="Esquema de entrada permite propiedades adicionales",
                            detail="Falta 'additionalProperties: false', habilitando ataques de mass assignment.",
                            remediation="Declarar 'additionalProperties: false' y listar solo atributos permitidos.",
                        )
                    )
                if not _has_bounded_fields(spec, req_schema):
                    findings.append(
                        Finding(
                            rule_id="API4-UNBOUNDED-INPUT",
                            owasp_category="API4",
                            severity="MEDIUM",
                            method=method_upper,
                            path=path,
                            title="Campos de entrada sin límites de tamaño o rango",
                            detail="Al menos un campo string carece de 'maxLength' o un número carece de 'maximum'.",
                            remediation="Definir cotas explícitas ('maxLength', 'minimum', 'maximum') en el contrato.",
                        )
                    )

    # API3: Exposición excesiva de propiedades sensibles en respuestas
    exposed_fields: list[str] = []
    for resp_code, resp_def in responses.items():
        resolved_resp = _resolve_ref(spec, resp_def)
        headers = resolved_resp.get("headers", {})
        if isinstance(headers, dict):
            cors_hdr = headers.get("Access-Control-Allow-Origin", {})
            if isinstance(cors_hdr, dict) and cors_hdr.get("schema", {}).get("default") == "*":
                findings.append(
                    Finding(
                        rule_id="API8-RESP-CORS-STAR",
                        owasp_category="API8",
                        severity="MEDIUM",
                        method=method_upper,
                        path=path,
                        title="Cabecera CORS comodín en respuesta",
                        detail=f"La respuesta {resp_code} define Access-Control-Allow-Origin con valor '*'.",
                        remediation="Especificar un origen exacto autorizado en la cabecera CORS.",
                    )
                )

        content = resolved_resp.get("content", {})
        if isinstance(content, dict):
            json_media = content.get("application/json", {})
            if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                props = _collect_schema_properties(spec, json_media["schema"])
                if str(resp_code) == "500":
                    verbose_hits = [k for k in props if k.lower() in VERBOSE_ERROR_FIELDS]
                    if verbose_hits:
                        findings.append(
                            Finding(
                                rule_id="API8-VERBOSE-ERROR",
                                owasp_category="API8",
                                severity="MEDIUM",
                                method=method_upper,
                                path=path,
                                title="Respuesta 500 con trazas internas verbosas",
                                detail=f"Campos de depuración expuestos: {', '.join(sorted(verbose_hits))}.",
                                remediation="Retornar problema genérico con correlation_id sin stack traces ni SQL.",
                            )
                        )
                else:
                    for prop_name in props:
                        if prop_name.lower() in SENSITIVE_RESPONSE_PROPERTIES:
                            exposed_fields.append(prop_name)

    if exposed_fields:
        unique_fields = sorted(set(exposed_fields))
        findings.append(
            Finding(
                rule_id="API3-SENSITIVE-EXPOSURE",
                owasp_category="API3",
                severity="CRITICAL",
                method=method_upper,
                path=path,
                title="Exposición de propiedades sensibles en respuesta",
                detail=f"El esquema de salida incluye: {', '.join(unique_fields)}.",
                remediation="Usar DTOs de salida con mínimo privilegio y remover campos internos sensibles.",
            )
        )

    # API4: Endpoints de colección GET sin paginación ni respuesta 429
    if method == "get" and "{" not in path and not path.startswith("/debug/"):
        resp_200 = _resolve_ref(spec, responses.get("200", {}))
        schema_200 = (
            resp_200.get("content", {}).get("application/json", {}).get("schema", {})
            if isinstance(resp_200.get("content"), dict)
            else {}
        )
        is_array_response = _resolve_ref(spec, schema_200).get("type") == "array"
        has_pagination = any(
            isinstance(p, dict) and str(p.get("name", "")).lower() in PAGINATION_PARAM_NAMES
            for p in parameters
        )
        if is_array_response and not has_pagination:
            findings.append(
                Finding(
                    rule_id="API4-NO-PAGINATION",
                    owasp_category="API4",
                    severity="HIGH",
                    method=method_upper,
                    path=path,
                    title="Colección GET sin paginación",
                    detail="La operación retorna un arreglo completo sin parámetros limit/page_size/cursor.",
                    remediation="Implementar paginación acotada (limit <= 50 o cursor opaco).",
                )
            )

    if "429" not in {str(code) for code in responses}:
        findings.append(
            Finding(
                rule_id="API4-NO-RATE-LIMIT",
                owasp_category="API4",
                severity="LOW",
                method=method_upper,
                path=path,
                title="Falta respuesta 429 de límite de tasa",
                detail="El contrato no documenta control de consumo excesivo (Too Many Requests).",
                remediation="Definir respuesta HTTP 429 y políticas de cuotas por cliente.",
            )
        )

    # API5: BFLA — DELETE o rutas /admin/ sin scope administrativo explícito
    if method == "delete" or "/admin/" in path:
        has_admin_scope = any("admin" in sc.lower() for sc in scopes)
        if not has_admin_scope:
            findings.append(
                Finding(
                    rule_id="API5-BFLA-ADMIN",
                    owasp_category="API5",
                    severity="CRITICAL",
                    method=method_upper,
                    path=path,
                    title="Función privilegiada sin scope administrativo",
                    detail="Una operación DELETE o /admin/ carece de scope 'admin:*' explícito.",
                    remediation="Exigir scopes administrativos dedicados y verificación RBAC/ABAC en servidor.",
                )
            )

    # API8: Falta documentación de respuestas 401/403
    response_codes = {str(code) for code in responses}
    if "401" not in response_codes or "403" not in response_codes:
        findings.append(
            Finding(
                rule_id="API8-MISSING-AUTH-RESP",
                owasp_category="API8",
                severity="LOW",
                method=method_upper,
                path=path,
                title="Faltan respuestas estándar 401/403",
                detail="El contrato no declara explícitamente respuestas de no autenticado (401) o prohibido (403).",
                remediation="Estandarizar respuestas 401 y 403 en todas las operaciones protegidas.",
            )
        )

    # API9: Gestión inadecuada de inventario — rutas deprecated o shadow
    is_deprecated = operation.get("deprecated") is True
    is_shadow = any(segment in path.lower() for segment in SHADOW_ROUTE_SEGMENTS)
    if is_deprecated or is_shadow:
        reason = "marcada como deprecated" if is_deprecated else "de entorno shadow/debug/beta"
        findings.append(
            Finding(
                rule_id="API9-SHADOW-INVENTORY",
                owasp_category="API9",
                severity="HIGH" if is_shadow else "MEDIUM",
                method=method_upper,
                path=path,
                title="Endpoint obsoleto o shadow expuesto",
                detail=f"La ruta '{path}' está {reason} dentro del contrato activo.",
                remediation="Retirar del gateway público y mantener inventario versionado con fechas de sunset.",
            )
        )

    return findings


def audit_openapi_spec(spec: dict[str, Any], source_label: str = "contract.yml") -> dict[str, Any]:
    """Ejecuta las reglas OWASP API Top 10 (2023) y retorna el resumen completo."""
    global_security = spec.get("security") if isinstance(spec.get("security"), list) else []
    findings: list[Finding] = _check_global_rules(spec)

    paths = spec.get("paths", {})
    endpoint_count = 0
    if isinstance(paths, dict):
        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            for method in HTTP_METHODS:
                operation = path_item.get(method)
                if not isinstance(operation, dict):
                    continue
                endpoint_count += 1
                findings.extend(
                    _check_operation_rules(spec, str(path), method, operation, global_security)
                )

    severity_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    owasp_counts: dict[str, int] = {
        "API1": 0,
        "API2": 0,
        "API3": 0,
        "API4": 0,
        "API5": 0,
        "API8": 0,
        "API9": 0,
    }
    penalty = 0
    for item in findings:
        severity_counts[item.severity] = severity_counts.get(item.severity, 0) + 1
        owasp_counts[item.owasp_category] = owasp_counts.get(item.owasp_category, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(item.severity, 2)

    score = max(0, 100 - penalty)
    info = spec.get("info", {})
    return {
        "source": source_label,
        "api_title": str(info.get("title", "API Sin Título")),
        "api_version": str(info.get("version", "0.0.0")),
        "openapi_version": str(spec.get("openapi", "3.x")),
        "endpoint_count": endpoint_count,
        "total_findings": len(findings),
        "penalty_points": penalty,
        "security_score": score,
        "grade": _score_to_grade(score),
        "severity_counts": severity_counts,
        "owasp_counts": owasp_counts,
        "findings": [item.to_dict() for item in findings],
    }


def audit_spec_file(spec_path: Path | str) -> dict[str, Any]:
    """Atajo de alto nivel para cargar y auditar un archivo OpenAPI."""
    path = Path(spec_path)
    spec = load_openapi_spec(path)
    return audit_openapi_spec(spec, source_label=path.name)
