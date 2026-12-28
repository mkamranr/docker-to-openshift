#!/usr/bin/env bash
# Builds dist/cmp-source-VERSION.tar.gz: everything the INTERNET build server needs to produce the air-gap bundle.
#
#   deployment/make-source-kit.sh VERSION
#
# Contents: backend + frontend sources (with lock files and Dockerfiles), the air-gap bundle template,
# build-airgap.sh, BUILD.md and the demo fixture used by the smoke test.
# Never includes .env files (except the demo fixture's fake ones), databases, node_modules, caches or dist/.
set -euo pipefail
VERSION="${1:-}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)?$ ]] || { echo "usage: $0 VERSION  (e.g. 1.0.0)" >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$ROOT/.bundle-tmp"
NAME="cmp-source-$VERSION"
STAGE="$WORK/$NAME"
OUT="$ROOT/dist"
die() { echo "ERROR: $*" >&2; exit 1; }

case "$STAGE" in "$WORK"/cmp-source-*) rm -rf "$STAGE" ;; *) die "refusing to clean $STAGE" ;; esac
mkdir -p "$STAGE/backend" "$STAGE/frontend" "$STAGE/airgap" "$STAGE/fixtures" "$OUT"

cp -R "$ROOT/deployment/airgap/build/." "$STAGE/"
cp -R "$ROOT/deployment/airgap/bundle/." "$STAGE/airgap/"
printf '%s\n' "$VERSION" > "$STAGE/VERSION"

cp -R "$ROOT/backend/app" "$ROOT/backend/alembic" "$STAGE/backend/"
cp "$ROOT/backend/alembic.ini" "$ROOT/backend/docker-entrypoint.sh" "$ROOT/backend/pyproject.toml" \
   "$ROOT/backend/requirements.lock" "$ROOT/backend/Dockerfile" "$STAGE/backend/"
for f in Dockerfile nginx.conf index.html package.json package-lock.json tsconfig.json vite.config.ts \
         tailwind.config.js postcss.config.js; do
  cp "$ROOT/frontend/$f" "$STAGE/frontend/"
done
cp -R "$ROOT/frontend/src" "$STAGE/frontend/src"
if [ -d "$ROOT/frontend/public" ]; then cp -R "$ROOT/frontend/public" "$STAGE/frontend/public"; fi
cp -R "$ROOT/shared/fixtures/demo-project" "$STAGE/fixtures/"
printf 'node_modules\ndist\n' > "$STAGE/frontend/.dockerignore"
printf '__pycache__\n*.pyc\n.pytest_cache\n' > "$STAGE/backend/.dockerignore"

# Remove anything that must not ship. Tests stay out of the images (only app code is copied by the Dockerfiles).
find "$STAGE" -type d \( -name __pycache__ -o -name .pytest_cache -o -name node_modules \) -prune -exec rm -rf {} +
find "$STAGE" -type f \( -name '*.pyc' -o -name '*.db' -o -name '*.sqlite*' -o -name '.env' \) \
  -not -path "$STAGE/fixtures/*" -delete
# LF line endings for everything that runs on Linux.
find "$STAGE" -type f \( -name '*.sh' -o -name '*.py' -o -name '*.yml' -o -name '*.md' -o -name '*.txt' -o -name '*.conf' \
  -o -name '*.template' -o -name 'Dockerfile' -o -name '*.lock' -o -name '*.toml' -o -name '*.ini' -o -name '.env.example' \
  -o -name 'VERSION' -o -name '*.mako' \) -not -path "$STAGE/fixtures/*" -exec sed -i 's/\r$//' {} +
chmod +x "$STAGE/build-airgap.sh" "$STAGE"/airgap/*.sh "$STAGE/backend/docker-entrypoint.sh"

# Sanity checks.
grep -q '^ldap3==' "$STAGE/backend/requirements.lock" || die "ldap3 missing from requirements.lock"
[ -f "$STAGE/frontend/package-lock.json" ] || die "package-lock.json missing"
if find "$STAGE" -name .env -not -path "$STAGE/fixtures/*" | grep -q .; then die ".env in the kit"; fi
while IFS= read -r -d '' f; do
  [ "$(tr -cd '\r' < "$f" | wc -c)" -eq 0 ] || die "CRLF in $f"
done < <(find "$STAGE" -type f \( -name '*.sh' -o -name 'Dockerfile' -o -name '*.lock' \) -print0)
bash -n "$STAGE/build-airgap.sh"
for s in "$STAGE"/airgap/*.sh; do bash -n "$s"; done

(cd "$STAGE" && find . -type f ! -name SHA256SUMS -print0 | sed -z 's|^\./||' | LC_ALL=C sort -z \
  | xargs -0 sha256sum -- > SHA256SUMS)
tar -C "$WORK" --owner=0 --group=0 --numeric-owner -czf "$OUT/$NAME.tar.gz" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
cp "$STAGE/BUILD.md" "$OUT/BUILD-$VERSION.md"
echo "built $OUT/$NAME.tar.gz ($(du -h "$OUT/$NAME.tar.gz" | cut -f1), $(grep -c . "$STAGE/SHA256SUMS") files)"
cat "$OUT/$NAME.tar.gz.sha256"
