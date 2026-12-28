#!/usr/bin/env bash
# End-to-end check of the running platform (offline). Creates one project named smoke-<timestamp>.
#   ./smoke-test.sh      (SMOKE_USER / SMOKE_PASSWORD if the bootstrap admin password was changed)
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=lib.sh
. ./lib.sh
[ -f .env ] || fail "run ./install.sh first"

say "Web UI"
if tls_enabled; then
  tls_bind="$(env_get CMP_UI_TLS_BIND)"; port="${tls_bind##*:}"; port="${port:-8443}"
  code="$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:$port/" || true)"
  [ "$code" = 200 ] && echo "ok    https://127.0.0.1:$port/ answers" || fail "web UI over HTTPS returned '$code'"
  redirect="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$(env_get CMP_UI_BIND | sed 's/.*://')/" || true)"
  [ "$redirect" = 308 ] && echo "ok    plain HTTP redirects to HTTPS" || echo "warn  plain HTTP returned '$redirect' (expected 308)"
  api_url="http://backend:8000"; skip_ui=1   # in-network checks go straight to the API
else
  api_url="http://frontend:8080"; skip_ui=0
fi

say "API checks (inside the backend image, on the compose network)"
tar -c tests fixtures | "${DC[@]}" run --rm --no-deps -T \
  -e CMP_RUN_MIGRATIONS=false -e SMOKE_UI_URL="$api_url" -e SMOKE_SKIP_UI="$skip_ui" \
  -e SMOKE_USER="${SMOKE_USER:-$(env_get CMP_BOOTSTRAP_ADMIN_USERNAME)}" \
  -e SMOKE_PASSWORD="${SMOKE_PASSWORD:-$(env_get CMP_BOOTSTRAP_ADMIN_PASSWORD)}" \
  --entrypoint sh backend -c 'mkdir -p /tmp/s && tar -x -C /tmp/s && python /tmp/s/tests/smoke_test.py'

say "At-rest checks: demo secrets must not be stored in plain text"
markers=(demo-fixture-not-a-real-secret demo-fixture-pass demo-fixture-password demo-fixture-token)
pattern_args=(); for m in "${markers[@]}"; do pattern_args+=(-e "$m"); done
db_hits="$("${DC[@]}" exec -T postgres pg_dump -U cmp -d cmp | grep -c -F "${pattern_args[@]}" || true)"
[ "$db_hits" = 0 ] && echo "ok    database contains no plaintext demo secrets" || fail "database dump contains $db_hits plaintext line(s)"
disk_hits="$("${DC[@]}" exec -T backend sh -c "grep -rlF ${pattern_args[*]} /data/artifacts | wc -l" || true)"
[ "$disk_hits" = 0 ] && echo "ok    artifact store contains no plaintext demo secrets" || fail "$disk_hits artifact file(s) contain plaintext"

printf '\nSMOKE TEST PASSED\n'
