# Guardrail API

[![CI](https://github.com/CodeJairo/guardrail-api/actions/workflows/ci.yml/badge.svg)](https://github.com/CodeJairo/guardrail-api/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/guardrail-api.svg?color=blue)](https://www.npmjs.com/package/guardrail-api)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.github.com/en/code-security/code-scanning)

[English](https://github.com/CodeJairo/guardrail-api/blob/main/README.md) · **Español**

**Controles de seguridad para tu API, guiados por su contrato OpenAPI.** Guardrail API lee tu especificación OpenAPI/Swagger, señala decisiones de diseño riesgosas (autenticación ausente, entradas sin validar, endpoints de administración expuestos) y, opcionalmente, prueba la API en ejecución para verificar que lo que promete el contrato se cumple de verdad. Está pensada para CI: códigos de salida estables, baselines para proyectos existentes y reportes SARIF para GitHub Code Scanning.

- **Análisis estático** de OpenAPI 2.0 / 3.0 / 3.1 (JSON o YAML), con cada hallazgo ubicado en la línea exacta de la especificación.
- **Pruebas dinámicas guiadas por el contrato** (DAST ligero): acceso sin credenciales a endpoints protegidos, cabeceras de seguridad, CORS y manejo de errores ante entradas malformadas.
- **Segura por defecto**: las pruebas dinámicas solo envían `GET`, `HEAD` y `OPTIONS`, salvo que lo autorices explícitamente.
- **Lista para CI**: umbrales con `--fail-on`, un baseline para que solo los hallazgos *nuevos* rompan el build, y reportes en consola, JSON, Markdown, HTML y SARIF.

---

## Inicio rápido

No hace falta instalar nada:

```bash
npx guardrail-api audit --spec ./openapi.yaml --static-only
```

```text
🛡️  GUARDRAIL API SECURITY AUDIT
Specification:  Vulnerable Demo Petstore API (openapi.yaml)
Operations:     6 endpoints analyzed

┌────────────┬──────────┬───────────┬──────────┬──────────┬──────────┐
│ CRITICAL   │ HIGH     │ MEDIUM    │ LOW      │ INFO     │ TOTAL    │
├────────────┼──────────┼───────────┼──────────┼──────────┼──────────┤
│ 2          │ 4        │ 2         │ 2        │ 0        │ 10       │
└────────────┴──────────┴───────────┴──────────┴──────────┴──────────┘

 CRITICAL  [ST-003] Sensitive Endpoint Exposed Without Security Constraints
   Location:     DELETE /admin/users (line 119, col 7)
   Description:  Endpoint DELETE /admin/users handles sensitive resources (matches keyword 'admin')
                 but has no authentication or authorization constraints declared.
   Remediation:  Protect DELETE /admin/users with strong authentication and role-based access control (RBAC).
...
❌ AUDIT FAILED: Security findings equal or exceed threshold 'CRITICAL'.
```

La salida de la herramienta está en inglés. Para verificar además lo que declara el contrato, añade la API en ejecución:

```bash
npx guardrail-api audit \
  --spec ./openapi.yaml \
  --target http://localhost:3000 \
  -H "Authorization: Bearer $API_TOKEN"
```

Para fijar la versión en un proyecto:

```bash
npm install --save-dev guardrail-api   # o: pnpm add -D guardrail-api
```

Requiere **Node.js 20 o superior**.

---

## Uso

### Análisis estático

Analiza solo el contrato. No necesita la API en ejecución, así que es rápido y seguro de correr en cada pull request.

```bash
guardrail-api audit --spec ./openapi.yaml --static-only
```

`--spec` acepta un archivo local o una URL (`--spec https://api.example.com/openapi.json`).

### Pruebas dinámicas

Cuando hay un target disponible (en `--target`, en el archivo de configuración o en `servers[0]` de la especificación), Guardrail API también le envía peticiones reales:

```bash
guardrail-api audit --spec ./openapi.yaml --target https://staging.example.com --fail-on high
```

Lo que conviene saber antes de apuntarla a un entorno:

- **El modo seguro está activo por defecto.** Solo se envían `GET`, `HEAD` y `OPTIONS`. Las operaciones que modifican estado se omiten y se listan en el reporte (`dynamicScope.skippedOperations`). Usa `--allow-destructive` para incluir `POST`/`PUT`/`PATCH`/`DELETE`, **solo contra un entorno desechable**: las pruebas pueden crear, modificar o borrar datos.
- **Credenciales.** Las cabeceras pasadas con `-H` se usan en las peticiones normales, pero las de credenciales (`Authorization`, `Cookie`, `Proxy-Authorization`, `X-API-Key`, cualquier cabecera `apiKey` declarada en `securitySchemes` y las listadas en `credentialHeaders`) se eliminan de las pruebas sin autenticación de DY-001. Así, un endpoint bien protegido nunca se reporta como vulnerable.
- **Dos identidades para BOLA.** Pasa las credenciales de un segundo usuario con `--auth-b "Authorization: Bearer <token del usuario B>"` (o `secondaryHeaders` en la configuración) y DY-005 comprueba si el usuario B puede leer objetos del usuario A (la identidad de `-H`). Sin ella, DY-005 se omite y aparece en `coverage.skippedRules`. Los IDs de `pathParams`/`example` deben pertenecer al usuario A.
- **IDs reales.** Los parámetros de ruta se rellenan primero con `pathParams` de la configuración, luego con `example`/`default`/`enum` de la especificación y por último con un valor según el tipo. Si un endpoint protegido responde `404` porque el ID no existe, se reporta como *inconcluso*, nunca como aprobado. Configura `pathParams` con IDs que existan en ese entorno para tener cobertura completa.
- **La cobertura queda registrada.** El reporte muestra las peticiones enviadas, las fallidas y los códigos de estado. Si el target no responde, la auditoría termina con código `2`, no con un falso "aprobado".

Usa `--dynamic-only` para omitir las reglas estáticas.

### Reportes

```bash
guardrail-api audit --spec ./openapi.yaml --format sarif    --output results.sarif  # GitHub Code Scanning
guardrail-api audit --spec ./openapi.yaml --format markdown --output report.md      # comentarios de PR / resúmenes de job
guardrail-api audit --spec ./openapi.yaml --format html     --output report.html    # página autocontenida
guardrail-api audit --spec ./openapi.yaml --format json     --output report.json    # procesamiento posterior
```

Sin `--output`, los formatos JSON, Markdown, HTML y SARIF se imprimen por la salida estándar. Con el formato `console` (el predeterminado) y una ruta en `--output`, el formato del archivo se deduce de la extensión (`.html`, `.md`, `.sarif`; cualquier otra, JSON).

---

## Uso en CI

### GitHub Action

La action oficial ejecuta la auditoría, sube el reporte SARIF a GitHub Code Scanning y hace fallar el job con el [código de salida](#códigos-de-salida) del CLI:

```yaml
name: API Security

on:
  pull_request:
  push:
    branches: [main]

jobs:
  guardrail:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # requerido para subir el SARIF a Code Scanning
    steps:
      - uses: actions/checkout@v4

      - uses: CodeJairo/guardrail-api@v2
        with:
          spec: ./docs/openapi.yaml
          fail-on: high
```

Para añadir pruebas dinámicas contra un entorno de staging, pasa el target y las credenciales desde secretos (un `Clave: Valor` por línea; los valores se enmascaran en el log):

```yaml
      - uses: CodeJairo/guardrail-api@v2
        with:
          spec: ./docs/openapi.yaml
          target: https://staging.example.com
          fail-on: high
          headers: |
            Authorization: Bearer ${{ secrets.STAGING_API_TOKEN }}
```

| Input | Por defecto | Descripción |
| :--- | :--- | :--- |
| `spec` | (obligatorio) | Especificación OpenAPI/Swagger, ruta local o URL. |
| `target` | | URL base de la API en ejecución para las pruebas dinámicas. |
| `fail-on` | el del CLI (`critical`) | `critical` \| `high` \| `medium` \| `low` \| `info`. |
| `format` | `sarif` | `sarif` \| `json` \| `markdown` \| `html` \| `console`. |
| `output` | `guardrail.<ext>` | Archivo del reporte (`guardrail.sarif` para SARIF). |
| `config` | | Archivo de configuración (`.guardrailrc.json` se detecta automáticamente). |
| `baseline` | | Archivo baseline: solo los hallazgos nuevos cuentan para `fail-on`. |
| `static-only` | `false` | Ejecuta solo las reglas estáticas. |
| `headers` | | Headers extra para las pruebas dinámicas, un `Clave: Valor` por línea. |
| `allow-destructive` | `false` | Envía también pruebas `POST`/`PUT`/`PATCH`/`DELETE` (solo entornos desechables). |
| `timeout` | | Timeout por petición en ms. |
| `version` | `2` | Versión o rango npm de `guardrail-api` a ejecutar. |
| `upload-sarif` | `true` | Sube el reporte a Code Scanning cuando `format` es `sarif`. |
| `working-directory` | `.` | Directorio de ejecución. Mantén la raíz del repositorio para que las ubicaciones del SARIF se resuelvan. |

| Output | Descripción |
| :--- | :--- |
| `exit-code` | `0` aprobado, `1` hallazgos iguales o superiores a `fail-on`, `2` el análisis no es confiable. |
| `report-path` | Ruta absoluta del archivo de reporte. |
| `total`, `critical`, `high`, `medium`, `low` | Conteo de hallazgos (formatos SARIF y JSON). |

- La action ejecuta `npx guardrail-api@<version>` y no necesita compilar nada. Si el runner no tiene Node.js 20+, instala Node 22 con `actions/setup-node`.
- El SARIF se sube aunque la auditoría falle; después el job falla con el código de salida del CLI. Usa `continue-on-error: true` y el output `exit-code` si prefieres decidir tú.
- `@v2` sigue la última versión `2.x`. Fija un tag completo (`@v2.1.0`) o un SHA de commit para builds totalmente reproducibles.

### Otros sistemas de CI

Cualquier CI con Node.js 20+ puede ejecutar el CLI directamente:

```bash
npx --yes guardrail-api@2 audit \
  --spec ./docs/openapi.yaml \
  --fail-on high \
  --format sarif \
  --output results.sarif
```

- Fija la versión mayor (`guardrail-api@2`) para que una futura versión mayor no rompa tu pipeline sin aviso.
- Ejecútalo desde la raíz del repositorio: las rutas del SARIF son relativas a ella, y así las herramientas de code scanning enlazan cada alerta con la línea correcta de tu especificación.
- Para añadir pruebas dinámicas, agrega `--target` y pasa el token desde un secreto: `-H "Authorization: Bearer $STAGING_API_TOKEN"`.

### Adopción en una API existente

La primera auditoría de una API madura suele arrojar decenas de hallazgos. En lugar de corregirlo todo antes de activar el CI, registra el estado actual en un **baseline** y haz que el CI falle solo con hallazgos nuevos:

```bash
# 1. Registrar los hallazgos actuales (crea .guardrail-baseline.json)
npx guardrail-api audit --spec ./openapi.yaml --static-only --update-baseline

# 2. Versionar el baseline junto al código
git add .guardrail-baseline.json

# 3. En CI, solo los hallazgos que no están en el baseline cuentan para --fail-on
npx guardrail-api audit --spec ./openapi.yaml --static-only --baseline .guardrail-baseline.json --fail-on high
```

- Cada hallazgo se identifica con una huella estable (regla, método, ruta, título y parámetro), así que el baseline no se desajusta entre ejecuciones.
- Los hallazgos del baseline no aparecen en `findings` ni en `summary`, pero se conservan en el reporte JSON bajo `baseline.findings`. Los que ya se corrigieron se listan en `baseline.stale`, y la consola sugiere actualizar el archivo con `--update-baseline`.
- Usa el mismo alcance (`--static-only`, `--target`…) al crear el baseline y al comprobarlo; si no, los hallazgos dinámicos aparecen como obsoletos.
- Si el archivo del baseline no existe, la auditoría falla con un error explícito (salvo con `--update-baseline`, que lo crea). Las ejecuciones con `--update-baseline` siempre terminan con código `0`.

### Códigos de salida

| Código | Significado |
| :--- | :--- |
| `0` | Aprobada: ningún hallazgo alcanza el umbral de `--fail-on`. |
| `1` | Hay al menos un hallazgo con severidad igual o superior a `--fail-on` (por defecto `critical`). |
| `2` | El escaneo no es fiable: argumentos o configuración inválidos, especificación ilegible, una regla falló, o se pidió análisis dinámico y el target no respondió. |

El código `2` tiene prioridad sobre el `1`: un escaneo incompleto nunca se reporta como resultado.

---

## Reglas

| ID | Tipo | Severidad por defecto | Qué revisa | CWE |
| :--- | :--- | :--- | :--- | :--- |
| [ST-001](#st-001) | Estática | High | Operaciones sin ningún requisito de seguridad | 306 |
| [ST-002](#st-002) | Estática | Medium | Entradas sin tipo o sin límites, riesgo de mass assignment | 20 |
| [ST-003](#st-003) | Estática | Critical | Endpoints sensibles o destructivos sin autenticación | 285 |
| [ST-004](#st-004) | Estática | High | Servidores en HTTP plano, API keys en la query | 319, 598 |
| [ST-005](#st-005) | Estática | High | Flujos OAuth2 implicit/password, HTTP Basic | 1390, 522 |
| [ST-006](#st-006) | Estática | Medium | Entradas que aceptan URLs (SSRF, open redirect) | 918 |
| [ST-007](#st-007) | Estática | High | Credenciales en valores `example`/`examples`/`default` | 798 |
| [DY-001](#dy-001) | Dinámica | Critical | Endpoints protegidos que responden sin credenciales | 306 |
| [DY-002](#dy-002) | Dinámica | Medium | Cabeceras de seguridad ausentes, exposición de versiones | 693 |
| [DY-003](#dy-003) | Dinámica | High | Orígenes CORS permisivos o reflejados | 942 |
| [DY-004](#dy-004) | Dinámica | High | Errores `500` ante entradas malformadas | 20 |
| [DY-005](#dy-005) | Dinámica | Critical | Objetos de un usuario legibles por otro (BOLA/IDOR) | 639 |
| [DY-006](#dy-006) | Dinámica | Low | Propiedades de respuesta ausentes del esquema documentado | 213 |
| [DY-007](#dy-007) | Dinámica | Medium | Trazas de pila, errores SQL y páginas de depuración en respuestas de error | 209 |
| [DY-008](#dy-008) | Dinámica | Medium | Métodos HTTP no documentados que responden `2xx`, `TRACE` | 749 |

La severidad puede variar según el hallazgo; la tabla muestra la severidad por defecto de cada regla.

### Cobertura del OWASP API Top 10

Cada hallazgo incluye las categorías del [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) de su regla: `owasp` en JSON y en las propiedades de los resultados SARIF, etiquetas `owasp-api-2023/APIn` en las reglas SARIF, y una etiqueta `OWASP APIn:2023` en la consola y en los reportes Markdown y HTML.

| Categoría | Reglas | Cobertura |
| :--- | :--- | :--- |
| API1:2023 Broken Object Level Authorization | DY-005 | Acceso de un usuario a objetos de otro (requiere una segunda identidad con `--auth-b`) |
| API2:2023 Broken Authentication | ST-001, ST-003, ST-005, DY-001 | Autenticación ausente o no aplicada, flujos débiles |
| API3:2023 Broken Object Property Level Authorization | ST-002, DY-006 | Mass assignment y propiedades no documentadas en las respuestas |
| API4:2023 Unrestricted Resource Consumption | ST-002 | Solo entradas sin límites, sin revisión de rate limiting |
| API5:2023 Broken Function Level Authorization | ST-003, DY-008 | Endpoints sensibles o destructivos sin autenticación, métodos no documentados (sin revisión por roles) |
| API6:2023 Unrestricted Access to Sensitive Business Flows | — | No cubierta (lógica de negocio) |
| API7:2023 Server Side Request Forgery | ST-006 | Entradas que aceptan URLs en el contrato (sin pruebas SSRF en vivo) |
| API8:2023 Security Misconfiguration | ST-004, ST-007, DY-002, DY-003, DY-004, DY-007 | Transporte, secretos filtrados, cabeceras, CORS, manejo de errores, errores verbosos |
| API9:2023 Improper Inventory Management | DY-008 | Métodos HTTP aceptados pero no documentados (sin inventario de versiones ni hosts) |
| API10:2023 Unsafe Consumption of APIs | — | No cubierta (depende del código del servidor) |

### Reglas estáticas

- <a id="st-001"></a>**ST-001 · Missing Authentication Scheme.** Reporta las operaciones que no declaran ningún requisito de seguridad, ni en la propia operación ni a nivel global. No se reportan las operaciones con `security: []` explícito (una decisión documentada de que sean públicas) ni los preflight `OPTIONS`, ni los endpoints de arranque de la autenticación (`/login`, `/register`, `/token`…), que deben ser públicos.
- <a id="st-002"></a>**ST-002 · Strict Parameter & Schema Validation.** Revisa parámetros y cuerpos de petición, recorriendo `properties`, `items`, `allOf`/`oneOf`/`anyOf` y `additionalProperties`, con protección contra referencias circulares. Para mantener el ruido bajo:
  - **Parámetro sin tipo** (Medium): un hallazgo por cada parámetro sin tipo ni schema.
  - **Entradas sin límites** (Low): como máximo **un hallazgo por operación**, que lista las cadenas sin `maxLength`/`pattern`/`enum`/`format` y los números sin `minimum`/`maximum`, incluidas las propiedades del body con su ruta JSON (p. ej. `body.address.zip`).
  - **Cuerpo de petición sin tipo** (High): un body sin `type`, `properties`, `items` ni composición.
  - **Mass assignment** (Medium): solo cuando un objeto que no declara `additionalProperties: false` contiene propiedades `readOnly: true` o nombres controlados por el servidor: `role(s)`, `admin`, `isAdmin`, `superuser`, `staff`, `permissions`, `privileges`, `scopes`, `balance`, `credit(s)`, `verified`, `emailVerified`, `approved`, `ownerId`, `tenantId`, `passwordHash`, `hashedPassword`, `passwordSalt`, `salt` (se comparan sin distinguir mayúsculas, `_` ni `-`). Los nombres genéricos como `status` o `password` se excluyen a propósito.
- <a id="st-003"></a>**ST-003 · Unprotected Sensitive Endpoints.** Señala los endpoints sin autenticación cuya ruta sugiere recursos sensibles, y los `DELETE`/`PUT`/`PATCH` sin autenticación. Los recursos privilegiados (`/admin`, `/roles`, `/permissions`, `/secrets`, `/billing`, `/keys`…) son Critical; los genéricos (`/users`, `/accounts`, `/settings`), High. Se excluyen los endpoints de arranque de la autenticación (`/login`, `/signup`, `/register`, `/oauth`, `/token`, `/refresh`, `/forgot-password`…), porque deben ser públicos.
- <a id="st-004"></a>**ST-004 · Insecure Transport.** Dos comprobaciones:
  - **Servidor en HTTP plano** (High; Medium si también se declara un servidor HTTPS para el mismo host): `servers[].url` en la raíz, en la ruta y en la operación (las variables se resuelven con su `default`), o `schemes: [http]` + `host` en Swagger 2.0. Se omiten los hosts locales y reservados: `localhost`, `127.x`, `::1`, `0.0.0.0`, `*.localhost`, `*.local`, `*.test`, `*.example`, `*.invalid` y `example.com/.org/.net`. No se reportan las URLs relativas, las variables sin resolver ni las specs Swagger 2.0 sin `schemes` explícito.
  - **API key en la query** (Medium; Low si ningún requisito de seguridad usa el esquema): esquemas `apiKey` con `in: query`, porque las URLs terminan en logs de acceso, proxies, el historial del navegador y la cabecera `Referer`, incluso con HTTPS.
- <a id="st-005"></a>**ST-005 · Weak OAuth2 Flows.** Señala los esquemas OAuth2 con el flujo `implicit` (High) o el flujo `password` del propietario del recurso (High), ambos desaconsejados por el OAuth 2.0 Security BCP (RFC 9700) y eliminados en OAuth 2.1, y la autenticación HTTP `basic` (Medium). Los esquemas definidos pero nunca referenciados se reportan como Low. No se reportan `authorizationCode`, `clientCredentials`, bearer ni digest.
- <a id="st-006"></a>**ST-006 · SSRF-Prone Parameters.** Reporta, **una vez por operación**, los parámetros y propiedades del body (de forma recursiva y con protección contra referencias circulares) que aceptan una URL: `format: uri`/`url`/`uri-reference`/`iri`, o nombres como `url`, `uri`, `callback`, `webhook`, `redirect`, `returnTo`, `feed`, `endpoint` y cualquiera que termine en `Url`/`Uri` (`callbackUrl`, `redirect_uri`, `image_url`…), comparados sin distinguir mayúsculas, `_` ni `-`. Los nombres ambiguos (`next`, `target`, `dest`, `destination`) solo cuentan si un ejemplo, valor por defecto o descripción muestra una URL, para no señalar cursores de paginación. Se omiten las entradas que no son cadenas, las `enum`/`const` y las `readOnly`. Medium; High si la operación no requiere autenticación.
- <a id="st-007"></a>**ST-007 · Secrets in Spec Examples.** Busca en los valores `example`, `examples` y `default` de toda la especificación (no en descripciones ni en extensiones `x-`) claves privadas PEM (Critical), access keys de AWS, tokens de GitHub y de Slack y claves live de Stripe (High), JWT, tokens `Bearer` y valores de alta entropía en campos con nombres como `password`, `secret`, `token` o `apiKey` (Medium). Se ignoran los marcadores evidentes (`your-api-key`, `changeme`, `xxxx`, `<token>`, `...`, valores que contienen `example`/`sample`/`dummy`…), las claves de ejemplo de la documentación de AWS y el token de ejemplo de jwt.io. El secreto nunca se imprime: los mensajes muestran sus 4 primeros caracteres y su longitud.

Los hallazgos de ST-004, ST-005 y ST-007 incluyen un JSON Pointer en `details.specPointer` (p. ej. `/servers/2`, `/components/securitySchemes/oauth/flows/implicit`), que se usa para la línea del reporte y para mantener distintas las huellas (fingerprints).

### Reglas dinámicas

- <a id="dy-001"></a>**DY-001 · Missing Authentication Enforcement.** Llama a cada operación protegida sin credenciales. Una respuesta `2xx` se reporta como una omisión de autenticación Critical. Las respuestas `404`/`405` y los errores de red se registran como inconclusos en `coverage.inconclusive`.
- <a id="dy-002"></a>**DY-002 · Security Headers Validation.** Revisa `X-Content-Type-Options: nosniff`, `Strict-Transport-Security` (solo en targets HTTPS: los navegadores la ignoran sobre HTTP), `X-Frame-Options` o `frame-ancestors` en la CSP, `Content-Security-Policy`, y la exposición de versiones en `X-Powered-By` y `Server`.
- <a id="dy-003"></a>**DY-003 · CORS Misconfiguration Check.** Envía `Origin: https://malicious-domain.com` y detecta orígenes reflejados (Critical si van con `Access-Control-Allow-Credentials: true`), comodines con credenciales y comodines en endpoints autenticados.
- <a id="dy-004"></a>**DY-004 · Input Validation Fuzzing & Error Handling.** Envía tipos inválidos y caracteres especiales en la ruta, la query y el body. Reporta las operaciones que responden `500` en lugar de un `400`/`422` controlado.
- <a id="dy-005"></a>**DY-005 · Broken Object Level Authorization (BOLA/IDOR).** OWASP API1:2023. Necesita una segunda identidad (`--auth-b` / `secondaryHeaders`); sin ella se omite. Para cada `GET` protegido direccionado por un parámetro de ruta con un ID *conocido* (de `pathParams` o de un `example` de la especificación, nunca un valor adivinado), pide el objeto como identidad A (`-H`) y luego como identidad B: las cabeceras de B reemplazan las cabeceras de credenciales de A y el resto se mantiene. Si ambas reciben `2xx` y B obtiene el mismo objeto, es un hallazgo Critical. "El mismo objeto" significa los mismos campos de identidad (`id`, `_id`, `uuid`, `*Id`, `*_id`) cuando el cuerpo de A los tiene; si no, el mismo cuerpo normalizado (claves ordenadas, sin marcas de tiempo ni IDs de petición). Si B recibe `401`/`403`/`404`, o un objeto distinto (el suyo), se aprueba. Que A no reciba `2xx`, un cuerpo vacío, la falta de un ID conocido u otro estado para B se registran como inconclusos. Las operaciones públicas (`security: []`) no se prueban. El `curl` de reproducción enmascara las credenciales de B (`Bearer <redacted>`). Si un objeto debe compartirse entre usuarios, suprime el hallazgo.
- <a id="dy-006"></a>**DY-006 · Undocumented Response Properties (Excessive Data Exposure).** OWASP API3:2023. Envía cada `GET` y compara un cuerpo JSON `2xx` con el esquema de respuesta documentado para ese estado (código exacto y luego `2XX`; `application/json` o cualquier tipo `+json`). Recorre objetos anidados y arrays y trata `allOf`/`oneOf`/`anyOf` como una unión, de modo que una propiedad declarada en cualquier rama cuenta como documentada; los valores `null` se aceptan. Solo se revisan los objetos cuyo esquema declara `properties`: las claves extra quedan documentadas con `additionalProperties: true`, un esquema en `additionalProperties` o un `patternProperties` que coincida; los esquemas sin `properties` (objetos libres) no se revisan. Un hallazgo por operación lista las rutas JSON (`$.address.internalCode`, `$[*].extra`), nunca sus valores. Low por defecto; High cuando un nombre no documentado parece sensible (`password`, `hash`, `salt`, `token`, `secret`, `apiKey`, `ssn`, `cvv`, `otp`, `internal`…; se excluyen los tokens de paginación).
- <a id="dy-007"></a>**DY-007 · Verbose Error Disclosure.** OWASP API8:2023. Provoca errores con entradas malformadas: parámetros de ruta y de query con `guardrail'"<>;--` en las operaciones `GET`, una petición a una ruta inexistente y, solo con `--allow-destructive`, un cuerpo JSON truncado en `POST`/`PUT`/`PATCH`. En las respuestas de error (`4xx`/`5xx`) busca errores SQL (MySQL, PostgreSQL, Oracle, SQL Server, SQLite, ORMs) y páginas de depuración de frameworks (Django, Werkzeug, Laravel, Symfony, ASP.NET, Rails, Express, cabeceras de depuración), ambos High; trazas de pila (Java, .NET, Python, Node.js, Go, PHP, Ruby o una propiedad `stack` en un error JSON), Medium; y rutas internas de archivos, Low. Un hallazgo por operación con extractos cortos y truncados.
- <a id="dy-008"></a>**DY-008 · Undocumented HTTP Methods.** OWASP API9:2023 / API5:2023. Para cada ruta documentada envía los métodos que la ruta no declara. En modo seguro solo se envía `GET` (en rutas que no documentan `GET`/`HEAD`); `POST`/`PUT`/`PATCH`/`DELETE` y un único `TRACE` (Cross-Site Tracing) solo se envían con `--allow-destructive`. Un `2xx` es un hallazgo (Medium; High para métodos que modifican estado); `404`/`405`/`501` y `401`/`403` están bien. Una petición de control a una ruta que no puede existir evita falsos positivos en servidores que responden a todo: si responde `2xx` para un método, ese método no se revisa. `OPTIONS` y `HEAD` nunca se reportan.

---

## Configuración

Guardrail API busca `.guardrailrc.json` (o `.guardrailrc`) en el directorio de trabajo. Usa `--config <ruta>` para cargar otro archivo. Las opciones de la línea de comandos tienen prioridad sobre la configuración.

Una configuración típica:

```json
{
  "$schema": "./node_modules/guardrail-api/schema/guardrailrc.schema.json",
  "failOn": "high",
  "baseline": ".guardrail-baseline.json",
  "ignore": {
    "endpoints": ["/health", "/internal/**"]
  },
  "rules": {
    "DY-002": "low"
  },
  "pathParams": {
    "userId": "42"
  }
}
```

La línea `$schema` activa el autocompletado y la validación en editores como VS Code. Además, el archivo se valida al cargarlo: las opciones desconocidas (con sugerencia ante errores de tipeo, como `failon` → `failOn`), los tipos incorrectos y los IDs de regla inexistentes detienen la ejecución con código `2` y la lista completa de problemas.

### Referencia

| Opción | Tipo | Descripción |
| :--- | :--- | :--- |
| `failOn` | `critical` \| `high` \| `medium` \| `low` \| `info` | Equivale a `--fail-on`. |
| `targetUrl` | URL | URL base para las pruebas dinámicas. Equivale a `--target`. |
| `timeout` | entero (ms) | Tiempo límite por petición. Por defecto `5000`. |
| `customHeaders` | objeto | Cabeceras añadidas a las peticiones dinámicas. Equivale a `-H`. |
| `credentialHeaders` | string[] | Nombres de cabeceras adicionales que llevan credenciales; se eliminan de las pruebas sin autenticación. |
| `allowDestructive` | booleano | Equivale a `--allow-destructive`. |
| `pathParams` | objeto | Valores reales para los parámetros de ruta, por nombre (`{ "userId": "42" }`). |
| `secondaryHeaders` | objeto | Cabeceras de credenciales de una segunda identidad para DY-005 (`{ "Authorization": "Bearer <token del usuario B>" }`). Equivale a `--auth-b`. |
| `baseline` | ruta | Archivo del baseline. Equivale a `--baseline`. |
| `ignore.endpoints` | string[] | Endpoints cuyos hallazgos se ignoran y que las reglas dinámicas **nunca prueban**. Ver abajo. |
| `ignore.rules` | string[] | IDs de reglas ignoradas en todo el proyecto. Las reglas dinámicas ignoradas no envían peticiones. |
| `rules` | objeto | Severidad por regla: una severidad, u `off` para descartar la regla (`{ "ST-002": "off" }`). |

Ignorar no es solo ocultar: los endpoints de `ignore.endpoints`, las reglas dinámicas de `ignore.rules` o puestas en `off`, y las operaciones cuyo `x-guardrail-ignore` cubre una regla quedan fuera de las propias peticiones, y se listan en el reporte (`dynamicScope.excludedOperations`, `dynamicScope.disabledRules`). Úsalo para endpoints que nunca deben llamarse, como un `GET` que reinicia datos.

**Patrones de endpoints** en `ignore.endpoints`:

- Una ruta exacta: `/health` ignora `/health`, pero no `/healthcare-records` ni `/health/live`.
- `*` coincide con un segmento (`/users/*` coincide con `/users/{id}`), `**` con cualquier número de segmentos (`/internal/**` coincide con `/internal` y `/internal/a/b`) y `?` con un carácter.
- Prefijo opcional de método HTTP: `"DELETE /users/*"` ignora solo la operación `DELETE`.
- Las plantillas de OpenAPI como `{id}` se comparan de forma literal.

### Supresión en la especificación

Las excepciones también pueden vivir en la propia especificación, junto al endpoint que las justifica, con la extensión `x-guardrail-ignore`. Acepta `true` (todas las reglas) o una lista de IDs de reglas, en tres niveles:

```yaml
x-guardrail-ignore: ["DY-004"]        # documento: aplica en todas partes
paths:
  /health:
    x-guardrail-ignore: true          # path item: todas las operaciones de /health
    get:
      responses: { "200": { description: OK } }
  /users/{id}:
    delete:
      x-guardrail-ignore: ["ST-003"]  # operación: solo DELETE /users/{id}
```

Nada se oculta en silencio: el reporte incluye el conteo `suppressed` por motivo (regla del config, endpoint del config, extensión en la especificación, baseline), y la consola muestra una línea de resumen.

---

## SARIF y GitHub Code Scanning

El reporte SARIF 2.1.0 está pensado para GitHub Code Scanning:

- **Ubicaciones exactas.** En especificaciones locales, cada hallazgo apunta a la línea y columna de la operación, del parámetro, del cuerpo de la petición, de la entrada de `servers`, del esquema de seguridad o del valor de ejemplo. Las especificaciones remotas (URL) se reportan sin línea.
- **Huellas estables** (`partialFingerprints`), para que GitHub siga, deduplique y cierre las alertas entre ejecuciones.
- **Severidad** mediante `security-severity`: Critical 9.5, High 8.0, Medium 5.5, Low 3.0, Info 1.0.
- **Metadatos de regla**: etiquetas CWE y del OWASP API Top 10 (`owasp-api-2023/API8`), precisión y un `helpUri` que apunta a la entrada de la regla en el README.

---

## API programática

El paquete también exporta el motor, con tipos para TypeScript:

```ts
import { writeFileSync } from 'node:fs';
import { runAudit, determineExitCode, generateSarifReport } from 'guardrail-api';

const report = await runAudit({
  specPathOrUrl: './openapi.yaml',
  staticOnly: true,
});

console.log(report.summary); // { critical, high, medium, low, info, total }
writeFileSync('results.sarif', generateSarifReport(report));
process.exitCode = determineExitCode(report, 'HIGH');
```

La CLI está disponible como `guardrail-api/cli` (`createCli`, `runCli`). Importarlas desde la entrada raíz sigue funcionando, pero está obsoleto y se eliminará en la 3.0.

---

## Benchmark

Una ejecución reproducible contra [VAmPI](https://github.com/erev0s/VAmPI), una API vulnerable a propósito (imagen fijada, en modo seguro y destructivo): de sus **9 vulnerabilidades documentadas, 2 se detectan con pruebas en vivo** (BOLA, con dos usuarios, e inyección SQL, con el error SQL filtrado como evidencia), **1 se señala desde el contrato** (el endpoint de debug sin autenticación) y **6 no se detectan** (cambio de contraseña ajeno, mass assignment, enumeración, ReDoS, rate limiting, clave JWT débil). La tabla completa, los falsos positivos encontrados y el comando para reproducirlo están en [benchmark/README.md](benchmark/README.md).

---

## Limitaciones

Guardrail API es una primera línea de defensa rápida, no un reemplazo de un escáner DAST completo (como OWASP ZAP o Burp Suite) ni de una prueba de penetración.

- Las reglas estáticas solo pueden juzgar lo que declara la especificación. Un contrato incompleto o desactualizado da resultados incompletos.
- Las pruebas dinámicas son ligeras a propósito: pocas peticiones por operación, sin rastreo (crawling) y sin flujos de login (pasa un token con `-H`).
- En modo seguro no se prueban las operaciones que modifican estado.
- La autorización entre usuarios (BOLA/IDOR) solo se prueba en objetos legibles con IDs conocidos y dos identidades (`--auth-b`). Todavía no se prueban los límites de tasa (rate limiting) ni los fallos de lógica de negocio.

---

## Referencia de comandos

```text
guardrail-api audit [opciones]

  -s, --spec <rutaOUrl>      Especificación OpenAPI/Swagger, ruta local o URL (obligatorio)
  -t, --target <url>         URL base de la API en ejecución para las pruebas dinámicas
  -c, --config <ruta>        Archivo de configuración (por defecto: ./.guardrailrc.json)
      --static-only          Ejecutar solo el análisis estático
      --dynamic-only         Ejecutar solo las pruebas dinámicas
      --allow-destructive    Enviar también pruebas POST/PUT/PATCH/DELETE
      --fail-on <severidad>  critical | high | medium | low | info (por defecto: critical)
  -f, --format <formato>     console | json | markdown | html | sarif (por defecto: console)
  -o, --output <ruta>        Guardar el reporte en un archivo
      --timeout <ms>         Tiempo límite por petición (por defecto: config o 5000)
  -H, --header <k:v...>      Cabeceras HTTP adicionales para las peticiones dinámicas
      --auth-b <k:v...>      Cabeceras de credenciales de un segundo usuario, para probar BOLA (DY-005)
      --baseline <archivo>   Solo cuentan los hallazgos que no están en este baseline
      --update-baseline      Escribir los hallazgos actuales en el baseline
  -h, --help                 Mostrar la ayuda
  -V, --version              Mostrar la versión
```

---

## Contribuir

Los reportes de bugs, las ideas de reglas y los pull requests son bienvenidos. Consulta [CONTRIBUTING.md](CONTRIBUTING.md) para preparar el entorno de desarrollo y añadir una regla, y [SECURITY.md](SECURITY.md) para reportar una vulnerabilidad de forma privada.

## Licencia

[MIT](LICENSE)
