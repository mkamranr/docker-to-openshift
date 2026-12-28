#!/usr/bin/env bash
# Container Migration Platform @VERSION@ - install or upgrade on the AIR-GAPPED server.
#
#   ./install.sh            first install, upgrade (with .env copied from the old folder), or re-apply .env
#
# Loads the images shipped in images/ and starts them. Never builds, never pulls, needs no internet.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=lib.sh
. ./lib.sh

say "Checking prerequisites"
command -v docker >/dev/null || fail "docker not found - install Docker Engine first (see DEPLOY.md, Prerequisites)"
docker info >/dev/null 2>&1 || fail "cannot talk to the Docker daemon (run as a user in the docker group, or with sudo)"
docker compose version >/dev/null 2>&1 || fail "the Docker Compose v2 plugin ('docker compose') is not installed"
echo "docker  $(docker version --format '{{.Server.Version}}')"
echo "compose $(docker compose version --short)"
arch="$(docker info --format '{{.Architecture}}')"
case "$arch" in x86_64|amd64) ;; *) fail "these images are for x86_64; this Docker host is '$arch'" ;; esac

if command -v sha256sum >/dev/null; then
  say "Verifying the bundle"
  sha256sum --quiet -c SHA256SUMS || fail "checksum mismatch - the bundle is incomplete or was modified; copy it again"
  echo "all files intact"
fi

say "Configuration (.env)"
gen_alnum()  { head -c 96 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
gen_fernet() { head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '\n'; }
env_set()    { if grep -qE "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi; }
if [ ! -f .env ]; then
  cp .env.example .env
  echo "created .env from .env.example"
fi
chmod 600 .env
[ -n "$(env_get CMP_POSTGRES_PASSWORD)" ]        || { env_set CMP_POSTGRES_PASSWORD "$(gen_alnum 32)"; echo "generated CMP_POSTGRES_PASSWORD"; }
[ -n "$(env_get CMP_MASTER_KEY)" ]               || { env_set CMP_MASTER_KEY "$(gen_fernet)"; echo "generated CMP_MASTER_KEY  (back up .env: without it stored secrets cannot be read)"; }
[ -n "$(env_get CMP_BOOTSTRAP_ADMIN_PASSWORD)" ] || { env_set CMP_BOOTSTRAP_ADMIN_PASSWORD "$(gen_alnum 20)"; echo "generated CMP_BOOTSTRAP_ADMIN_PASSWORD"; }
[ "$(env_get CMP_MASTER_KEY | tr -d '\n' | wc -c)" -eq 44 ] || fail "CMP_MASTER_KEY in .env is not a 44-character key"

say "Loading images (no registry is contacted)"
archive="images/cmp-images-@VERSION@.tar.gz"
[ -f "$archive" ] || fail "$archive is missing"
missing=0
while read -r img; do
  [ -n "$img" ] || continue
  docker image inspect "$img" >/dev/null 2>&1 || missing=1
done < images/IMAGES.txt
if [ "$missing" = 1 ]; then
  docker load -i "$archive"
else
  echo "already loaded"
fi
while read -r img; do
  [ -n "$img" ] || continue
  docker image inspect "$img" >/dev/null 2>&1 || fail "image $img is not loaded"
  echo "ok   $img"
done < images/IMAGES.txt

if tls_enabled; then
  say "HTTPS: using certs/tls.crt and certs/tls.key"
  tls_bind="$(env_get CMP_UI_TLS_BIND)"; tls_bind="${tls_bind:-0.0.0.0:8443}"
  port="$(env_get CMP_PUBLIC_HTTPS_PORT)"; port="${port:-${tls_bind##*:}}"
  suffix=":$port"; [ "$port" = "443" ] && suffix=""
  sed "s|@HTTPS_PORT_SUFFIX@|$suffix|g" nginx-tls.conf.template > nginx-tls.conf
  chmod 644 nginx-tls.conf certs/tls.crt
  chmod 644 certs/tls.key   # read by nginx (uid 101) inside the container; keep the folder itself private
  chmod 700 certs 2>/dev/null || true
  openssl x509 -in certs/tls.crt -noout -subject -enddate 2>/dev/null || echo "(openssl not available to show the certificate)"
else
  echo "HTTPS is off (no certs/tls.crt + certs/tls.key). Strongly recommended with Active Directory sign-in."
fi

say "Starting the platform"
if ! "${DC[@]}" up -d --remove-orphans; then
  printf '\n--- backend log (last 60 lines) ---\n'
  "${DC[@]}" logs --no-color --tail 60 backend || true
  cat >&2 <<'HINT'

The platform did not start. Common causes (look for these words in the log above):
  "password authentication failed"  the database was created by an earlier install with another .env:
                                    copy that .env here, or (no data to keep) ./uninstall.sh --purge && ./install.sh
  "address already in use" / "port is already allocated"
                                    change CMP_API_BIND / CMP_UI_BIND in .env
Full diagnostics: ./collect-logs.sh
HINT
  exit 1
fi

say "Waiting for the backend (database migrations run on start)"
cid="$("${DC[@]}" ps -q backend)"
status=unknown
for _ in $(seq 1 100); do
  status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null || echo unknown)"
  [ "$status" = healthy ] && break
  [ "$status" = unhealthy ] && break
  sleep 3
done
if [ "$status" != healthy ]; then
  "${DC[@]}" logs --tail 80 backend
  fail "the backend did not become healthy (status: $status). ./collect-logs.sh gathers diagnostics."
fi
"${DC[@]}" ps

host="$(hostname -f 2>/dev/null || hostname)"
if tls_enabled; then
  url="https://$host$suffix/"
else
  ui_bind="$(env_get CMP_UI_BIND)"; url="http://$host:${ui_bind##*:}/"
fi
say "Container Migration Platform @VERSION@ is running"
cat <<EOF
  Open      : $url
  Sign in   : $(env_get CMP_BOOTSTRAP_ADMIN_USERNAME)   (first time; password: grep ADMIN_PASSWORD .env)
  Next      : Settings > Active Directory to let users sign in with their domain account
  Check     : ./smoke-test.sh
EOF
