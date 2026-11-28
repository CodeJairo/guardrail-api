# Benchmark: VAmPI

A reproducible run of Guardrail API against [VAmPI](https://github.com/erev0s/VAmPI), a deliberately vulnerable REST API that publishes its OpenAPI spec and a list of the vulnerabilities it contains. The goal is an honest picture of what the current rules catch and what they miss, not a marketing score.

## Running it

Requirements: Docker, Node.js 20+, curl.

```bash
pnpm install && pnpm run build
bash benchmark/run.sh            # VAMPI_PORT=5055 by default
```

The script:

1. Verifies the pinned VAmPI spec (`benchmark/vampi/openapi3.yml`, SHA-256 checked; downloaded if missing).
2. Starts the pinned VAmPI image in vulnerable mode (`vulnerable=1`) on `127.0.0.1:$VAMPI_PORT`.
3. Calls `/createdb`, registers two users (`bench_a`, `bench_b`), logs both in (tokens A and B) and creates one book per user.
4. Runs `node bin/guardrail.js audit` twice, static + dynamic, authenticated as user A, with `pathParams` pointing at user B's objects (`username=bench_b`, `book_title=bench_book_b`):
   - `vampi-safe`: default safe mode (only `GET`/`HEAD`/`OPTIONS`).
   - `vampi-destructive`: `--allow-destructive` (VAmPI is disposable), after re-seeding.
   - Token B is passed with `--auth-b` only when `audit --help` lists that option (it does not in the version below).
5. Writes JSON reports, exit codes and a text summary to `benchmark/results/`, then stops the container.

It can also run in GitHub Actions: workflow **Benchmark (VAmPI)**, triggered manually.

## Versions

| Component | Version |
| :--- | :--- |
| VAmPI source / spec | commit [`f16052d`](https://github.com/erev0s/VAmPI/tree/f16052dce83f05847133ec98f01c5193a41de7d8) (2026-04-07) |
| VAmPI image | `erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12` (pushed 2026-04-07) |
| Guardrail API | 2.0.1 + `main` at `7cd2a1e` (rules ST-001..003, DY-001..004) |
| Run date | 2026-11-28 |

`benchmark/vampi/openapi3.yml` is copied unmodified from VAmPI, © 2020 erev0s, under the MIT License (see [`benchmark/vampi/LICENSE`](vampi/LICENSE)).

## Results

Real output of the run (`benchmark/results/summary.txt`, abridged to the non-repetitive lines):

```text
==> node bin/guardrail.js audit --spec benchmark/vampi/openapi3.yml --target http://127.0.0.1:5055 --config benchmark/results/guardrailrc.json --fail-on info --format json --output benchmark/results/vampi-safe.json -H Authorization: Bearer <token-A>
exit code: 1
==> node bin/guardrail.js audit ... --output benchmark/results/vampi-destructive.json --allow-destructive -H Authorization: Bearer <token-A>
exit code: 1

### vampi-safe (exit code 1)
operations: 14  findings: 25 (critical 0, high 13, medium 2, low 10, info 0)
dynamic mode: safe  skipped operations: 6
requests: sent 7, responded 7, network errors 0, timeouts 0, status codes {"200":3,"401":2,"404":1,"500":1}, inconclusive 0
by rule: ST-001=8 ST-002=8 ST-003=3 DY-002=5 DY-004=1

### vampi-destructive (exit code 1)
operations: 14  findings: 26 (critical 0, high 14, medium 2, low 10, info 0)
dynamic mode: destructive  skipped operations: 0
requests: sent 19, responded 19, network errors 0, timeouts 0, status codes {"200":3,"400":7,"401":6,"404":1,"500":2}, inconclusive 0
by rule: ST-001=8 ST-002=8 ST-003=3 DY-002=5 DY-004=2
```

**Headline: of VAmPI's 9 documented vulnerabilities, 1 is detected by a live probe (SQL injection, through its symptom), 1 is flagged from the contract only (the debug endpoint, as unauthenticated), and 7 are not detected.**

### VAmPI's documented vulnerabilities

| VAmPI vulnerability | Where | Result | Rule | Notes |
| :--- | :--- | :--- | :--- | :--- |
| SQL injection | `GET /users/v1/{username}` | **Detected (symptom)** | DY-004 | The fuzz value `fuzz'"<script>test` made the endpoint answer `500`. Manually confirmed as SQLi: `'` alone gives `500` and `x' OR '1'='1` returns `name1`'s record. Guardrail reports an unhandled error, not an injection: it does not confirm exploitability. |
| Excessive data exposure (debug endpoint) | `GET /users/v1/_debug` | **Flagged statically** | ST-001, ST-003 | Reported as a sensitive endpoint without auth (matched keyword `users`, not `debug`). No rule inspects response bodies for passwords or admin flags, so the exposure itself is not confirmed. |
| Broken Object Level Authorization | `GET /books/v1/{book_title}` | Not detected | | Needs a cross-user check (user A reading user B's book). No BOLA rule in this version; `--auth-b` is not available yet. |
| Unauthorized password change | `PUT /users/v1/{username}/password` | Not detected | | Same class as BOLA (A changes B's password). Not covered by any rule. |
| Mass assignment | `POST /users/v1/register` (`admin` field) | Not detected | | The `admin` field is not declared in the spec, so ST-002's mass-assignment check has nothing to inspect, and no dynamic rule sends undeclared fields. |
| User and password enumeration | `POST /users/v1/login` | Not detected | | Needs comparing error messages for existing/non-existing users. Not covered. |
| RegexDoS | `PUT /users/v1/{username}/email` | Not detected | | DY-004 fuzzes the body in destructive mode but sends no catastrophic-backtracking payload and does not measure latency. |
| Lack of resources and rate limiting | all | Not detected | | Rate limiting is not tested (see Limitations in the main README). |
| JWT authentication bypass via weak signing key | bearer tokens (`SECRET_KEY = 'random'`) | Not detected | | JWT secrets are not tested. |

### Findings that are not in VAmPI's list

| Finding | Count | Assessment |
| :--- | :--- | :--- |
| ST-001 `GET /createdb` without auth | 1 | **True positive.** Anyone can drop and recreate the database. Not in VAmPI's list (it is a test helper), but a real issue. |
| ST-001 `POST /users/v1/register`, `POST /users/v1/login` | 2 | **False positives.** Authentication bootstrap endpoints must be public. ST-003 already excludes them; ST-001 does not. |
| ST-001 `GET /` | 1 | **False positive** in practice: a static welcome message. |
| ST-001 / ST-003 `GET /users/v1`, `GET /users/v1/{username}`; ST-001 `GET /books/v1` | 5 | **Debatable.** Public by VAmPI's design, but they list every username and email (and every book title with its owner), which is a data exposure in a real API. |
| ST-002 unbounded inputs (Low) | 8 | Hygiene findings (strings without `maxLength`/`pattern`), not vulnerabilities by themselves. |
| DY-002 missing `X-Content-Type-Options`, clickjacking protection, CSP; `Server: Werkzeug/2.2.3 Python/3.11.15` | 4 | True observations (defense in depth, version disclosure). |
| DY-002 missing HSTS | 1 | **False positive in this context**: the target is plain HTTP on localhost, where HSTS has no effect. Valid for an HTTPS deployment. |
| DY-004 `DELETE /users/v1/{username}` returns `500` (destructive run only) | 1 | **False positive (benchmark artifact).** Not caused by the invalid input: the probe of `GET /createdb` (a `GET` that resets the database) deleted user A, and VAmPI crashes when a valid token belongs to a missing user. Reproduced manually: the same `DELETE` returns `401` before `/createdb` and `500` after it. |

### Observations

- **No DY-001 or DY-003 findings, correctly.** VAmPI's secured endpoints return `401` without credentials, and it sends no CORS headers.
- **Safe mode is not side-effect free when the API is not.** `GET /createdb` drops the database, and safe mode probes it because it is a `GET`. Against a real environment, exclude such endpoints from the spec you audit.
- **Most misses are authorization and business-logic flaws** (BOLA, password change, mass assignment, enumeration), which matches the documented limitations. The harness is already set up to measure a cross-user rule once one exists (token B, `pathParams` on user B's objects): re-run it and update this table.
