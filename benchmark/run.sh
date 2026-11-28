#!/usr/bin/env bash
# Reproducible benchmark: runs guardrail-api (this repository's build) against VAmPI,
# a deliberately vulnerable REST API (https://github.com/erev0s/VAmPI).
#
# Usage:  pnpm run build && bash benchmark/run.sh
# Env:    VAMPI_PORT (default 5055), VAMPI_IMAGE (default: pinned digest below)
#
# Requires: docker, node >= 20, curl. Results are written to benchmark/results/.
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$BENCH_DIR/.." && pwd)"
RESULTS_DIR="$BENCH_DIR/results"

# Pinned VAmPI version: image digest published from commit f16052d (2026-04-07).
VAMPI_COMMIT="f16052dce83f05847133ec98f01c5193a41de7d8"
VAMPI_IMAGE="${VAMPI_IMAGE:-erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12}"
VAMPI_SPEC="$BENCH_DIR/vampi/openapi3.yml"
VAMPI_SPEC_URL="https://raw.githubusercontent.com/erev0s/VAmPI/$VAMPI_COMMIT/openapi_specs/openapi3.yml"
VAMPI_SPEC_SHA256="35200f354f9c9968182fc19458295ed45bb4c368150348c46d5146a7e40a61c9"
PORT="${VAMPI_PORT:-5055}"
BASE="http://127.0.0.1:$PORT"
CONTAINER="guardrail-bench-vampi-$$"

log() { printf '\n==> %s\n' "$*"; }

for bin in docker node curl; do
  command -v "$bin" >/dev/null || { echo "Missing required tool: $bin" >&2; exit 2; }
done
[ -f "$REPO_DIR/dist/index.js" ] || { echo "Build first: pnpm run build" >&2; exit 2; }

# --- 1. OpenAPI spec (pinned commit, checksum verified) ---------------------
if [ ! -f "$VAMPI_SPEC" ]; then
  log "Downloading VAmPI spec at $VAMPI_COMMIT"
  curl -fsSL "$VAMPI_SPEC_URL" -o "$VAMPI_SPEC"
fi
actual_sha=$(node -e 'const c=require("crypto");process.stdout.write(c.createHash("sha256").update(require("fs").readFileSync(process.argv[1])).digest("hex"))' "$VAMPI_SPEC")
if [ "$actual_sha" != "$VAMPI_SPEC_SHA256" ]; then
  echo "Spec checksum mismatch: $actual_sha (expected $VAMPI_SPEC_SHA256)" >&2; exit 2
fi

# --- 2. Start VAmPI (vulnerable mode) ---------------------------------------
log "Starting $VAMPI_IMAGE on $BASE (vulnerable=1)"
docker run -d --rm --name "$CONTAINER" \
  -e vulnerable=1 -e tokentimetolive=3600 \
  -p "127.0.0.1:$PORT:5000" "$VAMPI_IMAGE" >/dev/null
trap 'log "Stopping VAmPI"; docker stop "$CONTAINER" >/dev/null 2>&1 || true' EXIT

for _ in $(seq 1 60); do
  curl -fsS "$BASE/" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "$BASE/" >/dev/null || { echo "VAmPI did not start" >&2; docker logs "$CONTAINER" >&2 || true; exit 2; }

# --- 3. Seed data: DB, two users, one book per user, tokens A and B -----------
json_field() { node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const v=JSON.parse(s)[process.argv[1]];if(v===undefined)process.exit(1);process.stdout.write(String(v))})' "$1"; }

seed() {
  curl -fsS "$BASE/createdb" >/dev/null
  for u in a b; do
    curl -fsS -X POST "$BASE/users/v1/register" -H 'Content-Type: application/json' \
      -d "{\"username\":\"bench_$u\",\"password\":\"Bench-pass-$u-1\",\"email\":\"bench_$u@example.com\"}" >/dev/null
  done
  TOKEN_A=$(curl -fsS -X POST "$BASE/users/v1/login" -H 'Content-Type: application/json' \
    -d '{"username":"bench_a","password":"Bench-pass-a-1"}' | json_field auth_token)
  TOKEN_B=$(curl -fsS -X POST "$BASE/users/v1/login" -H 'Content-Type: application/json' \
    -d '{"username":"bench_b","password":"Bench-pass-b-1"}' | json_field auth_token)
  for u in a b; do
    tok=$TOKEN_A; [ "$u" = b ] && tok=$TOKEN_B
    curl -fsS -X POST "$BASE/books/v1" -H 'Content-Type: application/json' -H "Authorization: Bearer $tok" \
      -d "{\"book_title\":\"bench_book_$u\",\"secret\":\"secret of bench_$u\"}" >/dev/null
  done
}

mkdir -p "$RESULTS_DIR"
# Real IDs so probes hit existing objects. They belong to user A (the -H identity), as
# DY-005 (BOLA) expects: A reads its own object, then user B (--auth-b) tries the same URL.
# GET /createdb resets the database, so it is excluded from probing: without this, safe
# mode would wipe the seeded users mid-run. Its static finding is suppressed as a result.
cat > "$RESULTS_DIR/guardrailrc.json" <<'EOF'
{
  "pathParams": {
    "username": "bench_a",
    "book_title": "bench_book_a"
  },
  "ignore": {
    "endpoints": ["GET /createdb"]
  }
}
EOF

AUTH_B_SUPPORTED=false
if node "$REPO_DIR/bin/guardrail.js" audit --help | grep -q -- '--auth-b'; then AUTH_B_SUPPORTED=true; fi

run_audit() {
  local name="$1"; shift
  # Paths relative to the repository root keep the reports free of machine-specific paths.
  local args=(audit --spec benchmark/vampi/openapi3.yml --target "$BASE" --config benchmark/results/guardrailrc.json
    --fail-on info --format json --output "benchmark/results/$name.json" "$@")
  if [ "$AUTH_B_SUPPORTED" = true ]; then
    args+=(--auth-b "Authorization: Bearer $TOKEN_B")
  fi
  # -H is variadic, so it goes last.
  args+=(-H "Authorization: Bearer $TOKEN_A")
  local shown="${args[*]//$TOKEN_A/<token-A>}"
  log "node bin/guardrail.js ${shown//$TOKEN_B/<token-B>}"
  set +e
  (cd "$REPO_DIR" && node bin/guardrail.js "${args[@]}" >/dev/null)
  local rc=$?
  set -e
  echo "exit code: $rc"
  echo "$rc" > "$RESULTS_DIR/$name.exit-code"
}

# --- 4. Audits ----------------------------------------------------------------
log "Seeding data (safe-mode run)"; seed
run_audit vampi-safe

log "Re-seeding data (destructive run: VAmPI is disposable)"; seed
run_audit vampi-destructive --allow-destructive

# --- 5. Summary ---------------------------------------------------------------
log "Summary (auth-b supported: $AUTH_B_SUPPORTED)"
node "$BENCH_DIR/summarize.mjs" "$RESULTS_DIR/vampi-safe.json" "$RESULTS_DIR/vampi-destructive.json" | tee "$RESULTS_DIR/summary.txt"
