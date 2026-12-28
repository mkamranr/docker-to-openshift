# Shared helpers for install.sh, uninstall.sh, smoke-test.sh and collect-logs.sh (sourced, not run).
# HTTPS for the web UI is switched on simply by placing certs/tls.crt and certs/tls.key next to this file.

say()  { printf '\n==> %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
env_get() { if [ -f .env ]; then grep -E "^$1=" .env | tail -n 1 | cut -d= -f2- || true; fi; }

tls_enabled() { [ -f certs/tls.crt ] && [ -f certs/tls.key ]; }

# docker compose with the right files (adds the HTTPS override when certificates are present).
DC=(docker compose --env-file .env -f docker-compose.yml)
if tls_enabled; then DC+=(-f docker-compose.tls.yml); fi
