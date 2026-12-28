#!/usr/bin/env bash
# Stops and removes the platform containers.
#   ./uninstall.sh           keep the data (database, encrypted artifacts), .env and the images
#   ./uninstall.sh --purge   ALSO delete the data and the images (asks for confirmation)
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=lib.sh
. ./lib.sh
[ -f .env ] || fail ".env not found: nothing was installed from this folder"

if [ "${1:-}" = "--purge" ]; then
  read -r -p "Delete ALL platform data (database + artifacts) and images? Type 'purge' to confirm: " ans
  [ "$ans" = "purge" ] || { echo "aborted"; exit 1; }
  "${DC[@]}" down --volumes
  while read -r img; do [ -n "$img" ] && docker image rm "$img" 2>/dev/null || true; done < images/IMAGES.txt
  echo "Removed containers, data volumes and images. .env is kept (delete it yourself if no longer needed)."
else
  "${DC[@]}" down
  echo "Containers removed. Data, .env and images are kept; ./install.sh starts the platform again."
fi
