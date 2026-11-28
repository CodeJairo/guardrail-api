# 🛡️ Guardrail API Security CLI

[![CI](https://github.com/CodeJairo/guardrail-api/actions/workflows/ci.yml/badge.svg)](https://github.com/CodeJairo/guardrail-api/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/guardrail-api.svg?color=blue)](https://www.npmjs.com/package/guardrail-api)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Node.js Version](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![pnpm version](https://img.shields.io/badge/pnpm-%3E%3D9-orange.svg)](https://pnpm.io)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.github.com/en/code-security/code-scanning)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

**Guardrail API** es una herramienta de línea de comandos (CLI) diseñada para auditar la seguridad de APIs modernas mediante un enfoque híbrido:
1. **Análisis Estático (OpenAPI Spec Linting)**: Inspecciona contratos OpenAPI/Swagger (JSON o YAML) en busca de esquemas de autenticación ausentes, validaciones débiles de tipos o parámetros, y endpoints críticos expuestos.
2. **Análisis Dinámico Ligero (DAST / Contract-Driven Probing)**: Ejecuta pruebas activas contra la API en vivo para verificar la obligatoriedad de autenticación, cabeceras HTTP de seguridad, configuraciones permisivas de CORS y manejo robusto de excepciones ante fuzzing de tipos (esperando `400 Bad Request` en lugar de fallos internos `500`).
3. **CI/CD Ready**: Permite definir umbrales de fallo (`--fail-on critical`) retornando código de salida `1` para pausar o cancelar pipelines en GitHub Actions, GitLab CI, etc.

---

## 🚀 Instalación y Requisitos

- **Node.js**: v20 o superior.
- **pnpm**: v9 o superior.

```bash
# Instalar dependencias y compilar
pnpm install
pnpm run build

# Enlace global local (opcional)
pnpm link --global
```

---

## 💻 Uso de la CLI

### 1. Auditoría Estática (Sin necesidad de API levantada)
Analiza el contrato OpenAPI local o remoto:

```bash
# Usando binario compilado
guardrail-api audit --spec ./swagger.json --static-only

# O directamente con pnpm start
pnpm start audit --spec ./swagger.yaml --static-only
```

### 2. Auditoría Completa (Estática + Dinámica)
Ejecuta tanto el análisis del contrato como los probes activos contra la API:

```bash
guardrail-api audit \
  --spec ./swagger.json \
  --target http://localhost:3000 \
  --fail-on high
```

> 🔒 **Modo seguro por defecto:** las pruebas dinámicas solo envían `GET`, `HEAD` y `OPTIONS`. Las operaciones que modifican estado se omiten y se listan en el reporte (`dynamicScope.skippedOperations`). Para incluirlas usa `--allow-destructive`, **únicamente contra un entorno desechable**.
>
> Las cabeceras pasadas con `-H` (p. ej. un token) se usan en las peticiones normales, pero se eliminan automáticamente de los probes de autenticación (DY-001), de modo que un endpoint bien protegido no genere falsos positivos.

### 3. Exportar Reportes (JSON, Markdown, HTML, SARIF)
```bash
# Reporte estándar SARIF para GitHub Code Scanning
guardrail-api audit --spec ./swagger.json --format sarif --output results.sarif

# Reporte interactivo HTML
guardrail-api audit --spec ./swagger.json --output report.html

# Reporte Markdown (ideal para GitHub Pull Request Summaries)
guardrail-api audit --spec ./swagger.json --format markdown --output report.md

# Reporte JSON (para ingesta en SIEM o herramientas CI/CD)
guardrail-api audit --spec ./swagger.json --format json --output report.json
```

---

## ⚙️ Archivo de Configuración (`.guardrailrc.json`)

Puedes crear un archivo `.guardrailrc.json` en la raíz de tu proyecto para ignorar falsos positivos o endpoints intencionalmente públicos (como endpoints de health checks), establecer cabeceras fijas o personalizar umbrales:

```json
{
  "failOn": "high",
  "ignore": {
    "endpoints": [
      "/health",
      "/metrics",
      "/api/v1/ping"
    ],
    "rules": [
      "ST-002"
    ]
  },
  "rules": {
    "ST-002": "off",
    "DY-002": "low"
  },
  "customHeaders": {
    "X-Internal-Audit": "true"
  },
  "timeout": 8000,
  "allowDestructive": false,
  "credentialHeaders": ["X-Auth-Token"]
}
```

- `allowDestructive`: equivalente a `--allow-destructive`.
- `credentialHeaders`: cabeceras adicionales que contienen credenciales. Se eliminan de los probes no autenticados (DY-001), junto con `Authorization`, `Cookie`, `Proxy-Authorization`, `X-API-Key` y las cabeceras `apiKey` declaradas en `securitySchemes`.
- **`rules`** (opcional): sobrescribe la severidad de todos los hallazgos de una regla. Acepta `critical`, `high`, `medium`, `low`, `info` (sin distinguir mayúsculas/minúsculas) u `off` para descartar los hallazgos de esa regla. Se aplica antes de calcular el resumen y el umbral `failOn`.

El CLI detecta automáticamente `.guardrailrc.json` en el directorio de trabajo, o puedes indicar una ruta con `--config <path>`.

---

## ⚙️ Opciones del Comando `audit`

| Flag | Descripción | Por Defecto |
| :--- | :--- | :--- |
| `-s, --spec <pathOrUrl>` | **Requerido**. Ruta local o URL de la especificación OpenAPI (JSON o YAML). | - |
| `-t, --target <url>` | URL base de la API en ejecución para las pruebas dinámicas. | `spec.servers[0]` |
| `--static-only` | Ejecutar únicamente análisis estático del contrato. | `false` |
| `--dynamic-only` | Ejecutar únicamente pruebas dinámicas contra el target. | `false` |
| `--allow-destructive` | Incluir probes con `POST`/`PUT`/`PATCH`/`DELETE` (pueden crear, modificar o borrar datos). Solo contra entornos desechables. | `false` |
| `--fail-on <severity>` | Nivel mínimo de severidad para retornar código de salida `1`: `critical`, `high`, `medium`, `low`, `info`. | `critical` |
| `-f, --format <format>` | Formato de salida: `console`, `json`, `markdown`, `html`. | `console` |
| `-o, --output <path>` | Guardar el informe generado en la ruta indicada. | - |
| `--timeout <ms>` | Tiempo límite por petición HTTP en milisegundos. | `5000` |
| `-H, --header <key:val...>` | Cabeceras HTTP adicionales para las peticiones dinámicas. | - |

---

## 🛡️ Catálogo de Reglas de Seguridad

### Reglas Estáticas (SAST)
- <a id="st-001"></a>**`ST-001: Missing Authentication Scheme`**:
  Verifica si los endpoints o la especificación carecen de esquemas de autenticación (JWT/Bearer, API Key, OAuth2). Las operaciones con `security: []` explícito (opt-out documentado) y las peticiones `OPTIONS` (preflight CORS) no se reportan.
- <a id="st-002"></a>**`ST-002: Strict Parameter & Schema Validation`**:
  Analiza parámetros y request bodies (recorriendo recursivamente `properties`, `items`, `allOf`/`oneOf`/`anyOf` y `additionalProperties`, con protección contra referencias circulares y límite de profundidad). Para mantener el ruido bajo:
  - **Parámetros sin tipo** (`MEDIUM`): un hallazgo por parámetro.
  - **Entradas sin límites** (`LOW`): como máximo **un hallazgo por operación** que lista los parámetros y propiedades del body (con su ruta JSON, p. ej. `body.address.zip`) sin `maxLength`/`pattern`/`enum`/`format` (cadenas) o `minimum`/`maximum` (números).
  - **Request body sin tipo** (`HIGH`): body sin `type`, `properties`, `items` ni composición.
  - **Mass Assignment** (`MEDIUM`): solo cuando un objeto del body que no declara `additionalProperties: false` contiene propiedades `readOnly: true` o con nombres de estado controlado por el servidor: `role`, `roles`, `admin`, `isAdmin`, `superuser`, `isSuperuser`, `staff`, `isStaff`, `permissions`, `privileges`, `scopes`, `balance`, `credit(s)`, `verified`, `isVerified`, `emailVerified`, `approved`, `isApproved`, `ownerId`, `tenantId`, `passwordHash`, `hashedPassword`, `passwordSalt`, `salt` (se comparan sin distinguir mayúsculas, `_` ni `-`). Nombres genéricos como `status` o `password` se excluyen a propósito. Un objeto abierto sin propiedades sensibles ya no se reporta.
- <a id="st-003"></a>**`ST-003: Unprotected Sensitive Endpoints`**:
  Identifica endpoints administrativos o de recursos sensibles (`/admin`, `/users`, `/accounts`, etc.) y métodos destructivos (`DELETE`, `PUT`, `PATCH`) expuestos sin autenticación. Los recursos privilegiados (`/admin`, `/roles`, `/secrets`, `/billing`...) son `CRITICAL`; los genéricos (`/users`, `/accounts`, `/settings`) son `HIGH`. Los endpoints de arranque de autenticación (`/login`, `/signup`, `/register`, `/oauth`, `/token`, `/refresh`, `/forgot-password`...) se excluyen, porque deben ser públicos por diseño.

### Reglas Dinámicas (DAST)
- <a id="dy-001"></a>**`DY-001: Missing Authentication Enforcement`**:
  Intenta consumir endpoints documentados como protegidos sin enviar credenciales. Dispara alerta `CRÍTICA` si la API responde con `200 OK` u otro código de éxito en lugar de `401 Unauthorized` o `403 Forbidden`.
- <a id="dy-002"></a>**`DY-002: Security Headers Validation`**:
  Verifica la presencia de `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, `X-Frame-Options` / CSP `frame-ancestors`, `Content-Security-Policy`, y alerta ante fugas de versión en `X-Powered-By` y `Server`.
- <a id="dy-003"></a>**`DY-003: CORS Misconfiguration Check`**:
  Envía peticiones con `Origin: https://malicious-domain.com` y detecta orígenes arbitrarios reflejados, orígenes con credenciales activas (`Access-Control-Allow-Credentials: true`) y comodines `*` en endpoints autenticados.
- <a id="dy-004"></a>**`DY-004: Input Validation Fuzzing & Error Handling`**:
  Envía entradas malformadas y tipos inconsistentes. Alerta con severidad `ALTA` si la API colapsa con `500 Internal Server Error` en vez de responder con una excepción controlada (`400 Bad Request` o `422 Unprocessable Entity`).

---

## 🔄 Integración con GitHub Actions

El paquete está publicado en npm, por lo que no es necesario clonar ni compilar el proyecto: basta con `npx guardrail-api@latest`. Para subir el reporte a GitHub Code Scanning con `github/codeql-action/upload-sarif`, el job necesita el permiso `security-events: write` (y `contents: read` para el checkout).

```yaml
name: API Security Audit

on:
  push:
    branches: [main]
  pull_request:

jobs:
  security-audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # requerido por upload-sarif
    steps:
      - uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: 22

      - name: Run Guardrail API Security Audit
        run: |
          npx --yes guardrail-api@latest audit \
            --spec ./docs/openapi.yaml \
            --target https://staging-api.example.com \
            --fail-on critical \
            --format sarif \
            --output results.sarif

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

> Ejecuta el comando desde la raíz del repositorio: el reporte SARIF usa rutas relativas a ese directorio (`uriBaseId: %SRCROOT%`) para que GitHub enlace cada alerta al archivo de la especificación.

### ¿Qué incluye el reporte SARIF?

- **Ubicación exacta (`region`)**: para especificaciones locales (JSON o YAML) cada hallazgo apunta a la línea y columna de la operación (`paths./pets/{id}.get`), del parámetro afectado o del `requestBody`; los hallazgos globales apuntan a `security` / `components.securitySchemes` (estáticos) o a `servers` (dinámicos). Las especificaciones remotas (URL) se reportan sin región.
- **Seguimiento entre ejecuciones (`partialFingerprints`)**: huella estable `guardrailFingerprint/v1` para que GitHub cierre o deduplique alertas correctamente.
- **Severidad (`security-severity`)**: `CRITICAL` → 9.5, `HIGH` → 8.0, `MEDIUM` → 5.5, `LOW` → 3.0, `INFO` → 1.0. Cada regla toma la severidad más alta entre su severidad por defecto y los hallazgos de la ejecución; el `level` de cada resultado (`error` / `warning` / `note`) sigue la severidad del hallazgo.
- **Metadatos de regla**: `tags` (`security`, `sast`/`dast`, CWE), `precision` y `helpUri` hacia la entrada de la regla en el catálogo de este README (por ejemplo [`#st-001`](#st-001)).

---

## 🧪 Pruebas Automatizadas

```bash
# Ejecutar suite completa de tests unitarios y de integración con Vitest
pnpm test
```
