#!/usr/bin/env bash
# Container Migration Platform - build the AIR-GAP bundle on a server WITH internet access.
#
#   ./build-airgap.sh
#
# Builds the backend and web UI images with Docker (downloads base images, Python packages pinned in
# backend/requirements.lock and npm packages pinned in frontend/package-lock.json), saves them together
# with PostgreSQL into one archive, and writes:
#
#   dist/cmp-airgap-<version>.tar.gz           <- copy this (and its .sha256) to the air-gapped server
#   dist/cmp-airgap-<version>.tar.gz.sha256
#
# Nothing is downloaded on the air-gapped server. Optional environment variables:
#   CMP_PLATFORM=linux/amd64           target CPU architecture of the air-gapped server
#   CMP_PYTHON_IMAGE / CMP_NODE_IMAGE / CMP_NGINX_IMAGE / CMP_POSTGRES_IMAGE   base image overrides
#   PIP_INDEX_URL / NPM_CONFIG_REGISTRY  internal package mirrors (if direct internet is not allowed)
#   HTTP_PROXY / HTTPS_PROXY / NO_PROXY  passed to the image builds when set
#   DOCKER=docker                       or "sudo docker", or podman (docker-compatible CLI)
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"

VERSION="$(tr -d ' \r\n' < VERSION)"
PLATFORM="${CMP_PLATFORM:-linux/amd64}"
PYTHON_IMAGE="${CMP_PYTHON_IMAGE:-python:3.11-slim}"
NODE_IMAGE="${CMP_NODE_IMAGE:-node:20-alpine}"
NGINX_IMAGE="${CMP_NGINX_IMAGE:-nginxinc/nginx-unprivileged:1.27-alpine}"
POSTGRES_IMAGE="${CMP_POSTGRES_IMAGE:-postgres:16-alpine}"
read -r -a DOCKER_CMD <<< "${DOCKER:-docker}"
BACKEND="cmp-backend:$VERSION"
FRONTEND="cmp-frontend:$VERSION"
NAME="cmp-airgap-$VERSION"
WORK="$ROOT/.build"
STAGE="$WORK/$NAME"
OUT="$ROOT/dist"

say()  { printf '\n==> %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
d()    { "${DOCKER_CMD[@]}" "$@"; }

say "Container Migration Platform $VERSION - air-gap build for $PLATFORM"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)?$ ]] || fail "VERSION file is missing or invalid"
command -v "${DOCKER_CMD[0]}" >/dev/null || fail "docker not found (install Docker, or set DOCKER=podman)"
d info >/dev/null 2>&1 || fail "cannot talk to the Docker daemon (add your user to the docker group, or DOCKER='sudo docker')"
for f in backend/Dockerfile backend/requirements.lock frontend/Dockerfile frontend/package-lock.json airgap/install.sh; do
  [ -f "$f" ] || fail "missing $f - run this script from the unpacked source kit"
done
command -v sha256sum >/dev/null || fail "sha256sum not found (coreutils)"
free_gb=$(df -Pk "$ROOT" | awk 'NR==2 {print int($4/1048576)}')
[ "${free_gb:-0}" -ge 6 ] || echo "warning: only ${free_gb} GB free here; the build needs about 6 GB"

proxy_args=()
for v in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do
  if [ -n "${!v:-}" ]; then proxy_args+=(--build-arg "$v=${!v}"); fi
done

say "Pulling base images"
for img in "$PYTHON_IMAGE" "$NODE_IMAGE" "$NGINX_IMAGE" "$POSTGRES_IMAGE"; do
  d pull --platform "$PLATFORM" "$img"
done

say "Building $BACKEND (Python packages from backend/requirements.lock)"
d build --platform "$PLATFORM" --pull=false -t "$BACKEND" \
  --build-arg "PYTHON_IMAGE=$PYTHON_IMAGE" --build-arg "PIP_INDEX_URL=${PIP_INDEX_URL:-}" \
  ${proxy_args[@]+"${proxy_args[@]}"} \
  --label "org.opencontainers.image.version=$VERSION" --label "org.opencontainers.image.title=cmp-backend" \
  backend

say "Building $FRONTEND (web UI from frontend/package-lock.json)"
d build --platform "$PLATFORM" --pull=false -t "$FRONTEND" \
  --build-arg "NODE_IMAGE=$NODE_IMAGE" --build-arg "NGINX_IMAGE=$NGINX_IMAGE" \
  --build-arg "NPM_CONFIG_REGISTRY=${NPM_CONFIG_REGISTRY:-}" \
  ${proxy_args[@]+"${proxy_args[@]}"} \
  --label "org.opencontainers.image.version=$VERSION" --label "org.opencontainers.image.title=cmp-frontend" \
  frontend

say "Checking the images"
want_arch="${PLATFORM#*/}"; want_arch="${want_arch%%/*}"
for img in "$BACKEND" "$FRONTEND" "$POSTGRES_IMAGE"; do
  arch="$(d image inspect --format '{{.Architecture}}' "$img")"
  [ "$arch" = "$want_arch" ] || fail "$img is $arch, expected $want_arch"
  echo "ok   $img ($arch)"
done
d run --rm --platform "$PLATFORM" --network none --entrypoint python "$BACKEND" \
  -c "import app.main, ldap3, paramiko, psycopg; print('ok   backend imports (offline)')"
# nginx -t resolves proxy_pass hosts; "backend" only exists on the compose network, so map it to a placeholder here.
d run --rm --platform "$PLATFORM" --network none --add-host backend:127.0.0.1 --entrypoint sh "$FRONTEND" \
  -c "test -s /usr/share/nginx/html/index.html && nginx -t -q && echo 'ok   web UI files and nginx config'"

say "Staging $NAME"
case "$STAGE" in "$WORK"/cmp-airgap-*) rm -rf "$STAGE" ;; *) fail "refusing to clean $STAGE" ;; esac
mkdir -p "$STAGE/images" "$OUT"
cp -R airgap/. "$STAGE/"
if [ -d fixtures ]; then cp -R fixtures "$STAGE/fixtures"; fi
# Fixed image references: the compose file only uses what is in images/ (never a registry).
grep -rl --exclude-dir=fixtures '@VERSION@\|@POSTGRES_IMAGE@' "$STAGE" | while IFS= read -r f; do
  sed -i "s|@VERSION@|$VERSION|g; s|@POSTGRES_IMAGE@|$POSTGRES_IMAGE|g" "$f"
done
printf '%s\n' "$BACKEND" "$FRONTEND" "$POSTGRES_IMAGE" > "$STAGE/images/IMAGES.txt"
find "$STAGE" -type f \( -name '*.sh' -o -name '*.yml' -o -name '*.conf' -o -name '*.md' -o -name '*.txt' \
  -o -name '.env.example' -o -name '*.py' \) -not -path "$STAGE/fixtures/*" -exec sed -i 's/\r$//' {} +
chmod +x "$STAGE"/*.sh

say "Saving images (this takes a few minutes)"
d save "$BACKEND" "$FRONTEND" "$POSTGRES_IMAGE" | gzip -6 > "$STAGE/images/cmp-images-$VERSION.tar.gz"
gzip -t "$STAGE/images/cmp-images-$VERSION.tar.gz" || fail "image archive is corrupt"
for img in "$BACKEND" "$FRONTEND" "$POSTGRES_IMAGE"; do
  printf '%s  %s\n' "$(d image inspect --format '{{.Id}}' "$img")" "$img"
done > "$STAGE/images/IMAGE-IDS.txt"

say "Checksums and archive"
if grep -rl --exclude-dir=fixtures '@VERSION@\|@POSTGRES_IMAGE@' "$STAGE"; then fail "unsubstituted placeholders"; fi
if find "$STAGE" -name .env -not -path "$STAGE/fixtures/*" | grep -q .; then fail ".env must not be in the bundle"; fi
(cd "$STAGE" && find . -type f ! -name SHA256SUMS -print0 | sed -z 's|^\./||' | LC_ALL=C sort -z \
  | xargs -0 sha256sum -- > SHA256SUMS)
tar -C "$WORK" --owner=0 --group=0 --numeric-owner -czf "$OUT/$NAME.tar.gz" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
cp "$STAGE/DEPLOY.md" "$OUT/DEPLOY-$VERSION.md"
rm -rf "$STAGE"

say "Done"
cat <<EOF
  Bundle   : $OUT/$NAME.tar.gz ($(du -h "$OUT/$NAME.tar.gz" | cut -f1))
  Checksum : $(cut -d' ' -f1 "$OUT/$NAME.tar.gz.sha256")
  Guide    : $OUT/DEPLOY-$VERSION.md

Copy $NAME.tar.gz and $NAME.tar.gz.sha256 to the air-gapped server, then:
  sha256sum -c $NAME.tar.gz.sha256
  tar -xzf $NAME.tar.gz && cd $NAME && ./install.sh
EOF
