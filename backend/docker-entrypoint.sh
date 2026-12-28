#!/bin/sh
set -eu
if [ "${CMP_RUN_MIGRATIONS:-true}" = "true" ]; then
  alembic upgrade head
fi
exec "$@"
