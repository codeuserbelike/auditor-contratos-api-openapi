# Guía de Aprendizaje — OWASP API Security Top 10 (2023) y Contratos OpenAPI

Esta guía resume los fundamentos técnicos de **seguridad de APIs con enfoque shift-left** aplicados en `auditor-contratos-api-openapi`, más **6 preguntas y respuestas de entrevista** grounded en los resultados reales del proyecto.

---

## 1. ¿Por qué auditar contratos OpenAPI antes de escribir código?

En arquitecturas bancarias y de microservicios, un error de diseño en el contrato OpenAPI (por ejemplo, un endpoint `/accounts/{account_id}` sin scopes, un `GET /accounts` sin paginación o un `requestBody` sin `additionalProperties: false`) se multiplica cuando distintos equipos generan servidores, SDKs y gateways a partir de esa misma especificación.

Integrar un auditor estático en CI (`--min-score 80`, salida `2` si falla) convierte la seguridad en una **regla verificable por contrato**:
- Reduce el costo de remediación al bloquear antipatrones en Pull Requests.
- Garantiza trazabilidad auditable (`reports/resumen_api_audit.json`).
- Complementa —pero no reemplaza— las pruebas dinámicas (DAST), SAST y validación de autorización en tiempo de ejecución.

---

## 2. Mapa OWASP API Security Top 10 (2023) aplicado al proyecto

1. **API1 — BOLA (Broken Object Level Authorization):** Un usuario autenticado manipula `account_id` o `transfer_id` para acceder a recursos ajenos. En OpenAPI exigimos scopes granulares y documentación explícita de verificación de *ownership*.
2. **API2 — Broken Authentication:** Ausencia de política global `security`, credenciales en query string (`in: query`) o uso de HTTP Basic sin expiración ni scopes.
3. **API3 — BOPLA (Broken Object Property Level Authorization):** Combina *Excessive Data Exposure* (exponer campos como `passphrase_hash` o `tax_identifier` en respuestas) y *Mass Assignment* (omitir `additionalProperties: false` en entradas).
4. **API4 — Unrestricted Resource Consumption:** Colecciones `GET` sin paginación (`limit`/`cursor`), entradas sin `maxLength`/`maximum` y falta de respuestas `429 Too Many Requests`.
5. **API5 — BFLA (Broken Function Level Authorization):** Operaciones `DELETE` o rutas `/admin/` accesibles sin un scope administrativo explícito (`admin:*`).
6. **API8 — Security Misconfiguration:** Uso de `http://` sin TLS, políticas CORS `*`, respuestas `500` con `stack_trace`/`sql_query` y omisión de respuestas estándar `401`/`403`.
7. **API9 — Improper Inventory Management:** Endpoints marcados como `deprecated: true` o rutas shadow (`/v0/`, `/beta/`, `/debug/`) aún publicados en el contrato activo.

---

## 3. 6 Preguntas y Respuestas de Entrevista

### P1. ¿Cuál es la diferencia práctica entre BOLA (`API1`) y BFLA (`API5`)?
**R:** **BOLA** es autorización a nivel de *objeto*: un cliente válido con `accounts:read` intenta leer `/accounts/9999` que pertenece a otro cliente. **BFLA** es autorización a nivel de *función*: un usuario estándar intenta invocar `DELETE /admin/users` sin poseer el alcance `admin:users`. En `banco_legacy_openapi.yml` detectamos `6` hallazgos de `API1` y `3` de `API5`, todos reducidos a `0` en la versión `v2.0`.

### P2. ¿Por qué `additionalProperties: false` en OpenAPI ayuda contra `API3`?
**R:** Evita que clientes maliciosos envíen propiedades inesperadas en un `POST` o `PATCH` (por ejemplo, `role: "admin"` o `balance: 99999`) que podrían ser mapeadas automáticamente al modelo interno (*mass assignment*). En el auditor, esta regla marca `API3-MASS-ASSIGNMENT` (`HIGH`) y se complementa con la validación del lado del servidor.

### P3. ¿Un contrato OpenAPI con `Score 100/100 (Grado A)` garantiza que la API no tiene vulnerabilidades?
**R:** No. La auditoría estática del contrato valida que los controles de diseño estén declarados correctamente (TLS, OAuth 2.1, scopes, paginación, `429`, `additionalProperties: false`), pero **la verificación real de ownership en base de datos, rate-limiting efectivo en el gateway y rotación de credenciales deben probarse en runtime** con pruebas de integración y DAST.

### P4. ¿Por qué el CLI devuelve código de salida `2` en lugar de `1` cuando falla `--min-score`?
**R:** Permite distinguir un fallo controlado de política de seguridad (*CI/CD Gate FAIL*, código `2`) de un error inesperado de ejecución o sintaxis (código `1`). En `banco_legacy_openapi.yml` el auditor retorna `2` con puntaje `0/100`; en `banco_hardened_openapi.yml` retorna `0` con puntaje `100/100`.

### P5. ¿Cómo se mitigaron riesgos de seguridad en el propio código Python del auditor?
**R:** Se utilizó `yaml.safe_load` para evitar deserialización arbitraria de YAML, `html.escape(..., quote=True)` para impedir XSS en `reports/reporte_api_audit.html`, cero sentencias `assert` en `src/` y `main.py`, además de `bandit -r src main.py -ll` y permisos mínimos (`contents: read`) en GitHub Actions.

### P6. ¿Qué limitaciones tiene el modelo de puntaje actual (`max(0, 100 - penalización)`)?
**R:** En contratos muy deteriorados como `banco_legacy_openapi.yml` (`422` puntos de penalización acumulados por `70` hallazgos), el score se satura en `0/100`. Para comparaciones ejecutivas entre múltiples APIs legadas convendría normalizar la penalización por número de endpoints (densidad de hallazgos) o mostrar también el conteo absoluto por severidad.
