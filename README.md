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
pnpm start -- audit --spec ./swagger.yaml --static-only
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
- **`ST-001: Missing Authentication Scheme`**:
  Verifica si los endpoints o la especificación carecen de esquemas de autenticación (JWT/Bearer, API Key, OAuth2).
- **`ST-002: Strict Parameter & Schema Validation`**:
  Detecta parámetros sin tipo, cadenas sin restricciones de longitud o formato (`maxLength`, `pattern`), números sin límites (`minimum`, `maximum`) y objetos de request body sin `additionalProperties: false` (riesgo de Mass Assignment).
- **`ST-003: Unprotected Sensitive Endpoints`**:
  Identifica endpoints administrativos o de recursos sensibles (`/admin`, `/users`, `/accounts`, etc.) y métodos destructivos (`DELETE`, `PUT`, `PATCH`) expuestos sin autenticación.

### Reglas Dinámicas (DAST)
- **`DY-001: Missing Authentication Enforcement`**:
  Intenta consumir endpoints documentados como protegidos sin enviar credenciales. Dispara alerta `CRÍTICA` si la API responde con `200 OK` u otro código de éxito en lugar de `401 Unauthorized` o `403 Forbidden`.
- **`DY-002: Security Headers Validation`**:
  Verifica la presencia de `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, `X-Frame-Options` / CSP `frame-ancestors`, `Content-Security-Policy`, y alerta ante fugas de versión en `X-Powered-By` y `Server`.
- **`DY-003: CORS Misconfiguration Check`**:
  Envía peticiones con `Origin: https://malicious-domain.com` y detecta orígenes arbitrarios reflejados, orígenes con credenciales activas (`Access-Control-Allow-Credentials: true`) y comodines `*` en endpoints autenticados.
- **`DY-004: Input Validation Fuzzing & Error Handling`**:
  Envía entradas malformadas y tipos inconsistentes. Alerta con severidad `ALTA` si la API colapsa con `500 Internal Server Error` en vez de responder con una excepción controlada (`400 Bad Request` o `422 Unprocessable Entity`).

---

## 🔄 Integración con GitHub Actions

```yaml
name: API Security Audit

on:
  push:
    branches: [main]
  pull_request:

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: 22

      - name: Setup pnpm
        uses: pnpm/action-setup@v4

      - name: Install dependencies & Build
        run: |
          pnpm install --frozen-lockfile
          pnpm run build

      - name: Run Guardrail API Security Audit
        run: |
          ./bin/guardrail.js audit \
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

---

## 🧪 Pruebas Automatizadas

```bash
# Ejecutar suite completa de tests unitarios y de integración con Vitest
pnpm test
```
