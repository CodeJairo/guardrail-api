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
4. Runs `node bin/guardrail.js audit` twice, static + dynamic, authenticated as user A (`-H`) with user B as the second identity (`--auth-b`). `pathParams` point at user A's objects (`username=bench_a`, `book_title=bench_book_a`), which is what DY-005 (BOLA) needs: A reads its own object, then B tries the same URL. `GET /createdb` is excluded with `ignore.endpoints`, because it resets the database (see Observations).
   - `vampi-safe`: default safe mode (only `GET`/`HEAD`/`OPTIONS`).
   - `vampi-destructive`: `--allow-destructive` (VAmPI is disposable), after re-seeding.
5. Writes JSON reports, exit codes and a text summary to `benchmark/results/`, then stops the container.

It can also run in GitHub Actions: workflow **Benchmark (VAmPI)**, triggered manually.

## Versions

| Component | Version |
| :--- | :--- |
| VAmPI source / spec | commit [`f16052d`](https://github.com/erev0s/VAmPI/tree/f16052dce83f05847133ec98f01c5193a41de7d8) (2026-04-07) |
| VAmPI image | `erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12` (pushed 2026-04-07) |
| Guardrail API | `main` at `692a630` (rules ST-001..007, DY-001..008) |
| Run date | 2026-11-28 |

`benchmark/vampi/openapi3.yml` is copied unmodified from VAmPI, © 2020 erev0s, under the MIT License (see [`benchmark/vampi/LICENSE`](vampi/LICENSE)).

## Results

Real output of the run (`benchmark/results/summary.txt`, totals only):

```text
### vampi-safe (exit code 1)
operations: 14  findings: 24 (critical 1, high 10, medium 3, low 10, info 0)
dynamic mode: safe  skipped operations: 6
requests: sent 24, responded 24, network errors 0, timeouts 0, status codes {"200":12,"401":2,"404":6,"405":2,"500":2}, inconclusive 0
by rule: ST-001=5 ST-002=8 ST-003=3 ST-007=1 DY-002=4 DY-004=1 DY-005=1 DY-007=1

### vampi-destructive (exit code 1)
operations: 14  findings: 24 (critical 1, high 10, medium 3, low 10, info 0)
dynamic mode: destructive  skipped operations: 0
requests: sent 84, responded 84, network errors 0, timeouts 0, status codes {"200":12,"400":12,"401":10,"404":10,"405":38,"500":2}, inconclusive 0
by rule: ST-001=5 ST-002=8 ST-003=3 ST-007=1 DY-002=4 DY-004=1 DY-005=1 DY-007=1
```

Both runs find the same issues: in VAmPI, every vulnerability Guardrail API detects is reachable with `GET`, so safe mode loses nothing here.

**Headline: of VAmPI's 9 documented vulnerabilities, 2 are detected by live probes (BOLA and SQL injection), 1 is flagged from the contract only (the debug endpoint, as unauthenticated), and 6 are not detected.**

### VAmPI's documented vulnerabilities

| VAmPI vulnerability | Where | Result | Rule | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Broken Object Level Authorization | `GET /books/v1/{book_title}` | **Detected** | DY-005 (Critical) | User B received user A's book (`bench_book_a`): both got `200` with the same body. The reproduction `curl` masks B's token. |
| SQL injection | `GET /users/v1/{username}` | **Detected** | DY-007 (High), DY-004 (High) | DY-007 shows the evidence directly: the error response leaks `sqlite3.OperationalError` with the broken SQL statement, a Werkzeug debug page and a Python stack trace. DY-004 reports the `500` it causes. |
| Excessive data exposure (debug endpoint) | `GET /users/v1/_debug` | **Flagged statically** | ST-001, ST-003 | Reported as a sensitive endpoint without auth (matched keyword `users`). DY-006 does not flag the passwords it returns because the spec documents them in the response schema. |
| Unauthorized password change | `PUT /users/v1/{username}/password` | Not detected | | Same class as BOLA, but on a write: DY-005 only probes `GET`, to avoid changing another user's data. |
| Mass assignment | `POST /users/v1/register` (`admin` field) | Not detected | | The `admin` field is not declared in the spec, so ST-002 has nothing to inspect, and no dynamic rule sends undeclared fields. |
| User and password enumeration | `POST /users/v1/login` | Not detected | | Needs comparing error messages for existing and non-existing users. Not covered. |
| RegexDoS | `PUT /users/v1/{username}/email` | Not detected | | No catastrophic-backtracking payloads and no latency measurement. |
| Lack of resources and rate limiting | all | Not detected | | Rate limiting is not tested (see Limitations in the main README). |
| JWT authentication bypass via weak signing key | bearer tokens (`SECRET_KEY = 'random'`) | Not detected | | JWT secrets are not tested. |

### Findings that are not in VAmPI's list

| Finding | Count | Assessment |
| :--- | :--- | :--- |
| ST-007 JWT in the example of `POST /users/v1/login` | 1 | **True observation.** The spec publishes a real token signed by the API (expired). Example values should be obvious placeholders. |
| ST-001 `GET /` | 1 | **False positive** in practice: a static welcome message. |
| ST-001 / ST-003 `GET /users/v1`, `GET /users/v1/{username}`; ST-001 `GET /books/v1` | 5 | **Debatable.** Public by VAmPI's design, but they list every username and email (and every book title with its owner), which is a real exposure in most APIs. |
| ST-002 unbounded inputs (Low) | 8 | Hygiene findings (strings without `maxLength`/`pattern`), not vulnerabilities by themselves. |
| DY-002 missing `X-Content-Type-Options`, clickjacking protection, CSP; `Server: Werkzeug/2.2.3 Python/3.11.15` | 4 | True observations (defense in depth, version disclosure). |
| ST-001 `GET /createdb` without auth | suppressed | **True positive, suppressed on purpose** by `ignore.endpoints` (`suppressed.byReason.configEndpoint: 1`). Anyone can drop and recreate the database. |

### Observations

- **Ignoring an endpoint must stop the requests.** `GET /createdb` drops the database. In the first version of this benchmark, safe mode probed it because it is a `GET`, wiping user A mid-run and causing a false `500` finding. Ignored endpoints are now never probed (`dynamicScope.excludedOperations`), which this run relies on.
- **Fixed after the first run:** ST-001 no longer flags `/login` and `/register`, and DY-002 no longer asks for HSTS on a plain-HTTP target. Both were false positives in the previous version of this table.
- **No DY-001, DY-003, DY-006 or DY-008 findings, correctly.** Secured endpoints return `401` without credentials, VAmPI sends no CORS headers, its responses match the documented schemas, and undocumented methods answer `405`.
- **Most misses are authorization on writes and business-logic flaws** (password change, mass assignment, enumeration), which matches the documented limitations.
