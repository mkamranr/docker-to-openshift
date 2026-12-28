#!/usr/bin/env bash
# Collects diagnostics into cmp-logs-<timestamp>.tar.gz for support. Contains NO .env, keys or passwords.
set -uo pipefail
cd "$(dirname "$0")"
# shellcheck source=lib.sh
. ./lib.sh
out="cmp-logs-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
{ docker version; echo; docker compose version; echo
  docker info --format '{{.OperatingSystem}} {{.Architecture}} cgroup={{.CgroupVersion}}'
  echo; cat images/IMAGES.txt; echo "tls: $(tls_enabled && echo on || echo off)"; } > "$out/versions.txt" 2>&1
"${DC[@]}" ps -a > "$out/ps.txt" 2>&1
for s in postgres backend worker frontend; do
  "${DC[@]}" logs --no-color --timestamps --tail 5000 "$s" > "$out/$s.log" 2>&1
done
"${DC[@]}" config 2>&1 | sed -E 's/((PASSWORD|MASTER_KEY|DATABASE_URL)[^:]*:).*/\1 <redacted>/' > "$out/compose-config.redacted.yml"
tar -czf "$out.tar.gz" "$out" && rm -r "$out"
echo "wrote $out.tar.gz (no secrets inside; check before sharing)"
