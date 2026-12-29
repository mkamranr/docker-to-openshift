#!/usr/bin/env bash
# End-to-end test of one-command server enrollment on a real Linux host (used by CI).
#
# Runs the platform API locally, creates an enrollment, then runs the real enrollment command
# (`curl ... | sudo bash`) on this machine. Checks that the platform registered the machine over
# SSH with a verified host key and can discover a running container on it.
#
# Needs: root via sudo, docker, openssh-server listening on port 22, python with the backend installed.
set -euo pipefail

API=http://127.0.0.1:8000
WORK=$(mktemp -d)
ADMIN_PW="e2e-admin-password-123"

export CMP_DATABASE_URL="sqlite:///$WORK/cmp.db"
export CMP_MASTER_KEY
CMP_MASTER_KEY=$(python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
export CMP_ARTIFACT_DIR="$WORK/artifacts"
export CMP_BOOTSTRAP_ADMIN_USERNAME=admin
export CMP_BOOTSTRAP_ADMIN_PASSWORD="$ADMIN_PW"
export CMP_JOB_EXECUTION=eager

cd "$(dirname "$0")/../.."
python -m alembic upgrade head
python -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 > "$WORK/api.log" 2>&1 &
API_PID=$!
cleanup() { kill "$API_PID" 2>/dev/null || true; docker rm -f e2e-web >/dev/null 2>&1 || true; }
trap cleanup EXIT

for _ in $(seq 1 60); do curl -fs "$API/api/v1/health" >/dev/null && break; sleep 1; done
curl -fs "$API/api/v1/health" >/dev/null || { cat "$WORK/api.log"; exit 1; }

docker run -d --name e2e-web nginx:alpine >/dev/null

TOKEN=$(curl -fsS -X POST "$API/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
AUTH="Authorization: Bearer $TOKEN"

sudo mkdir -p /srv/e2e-apps
ENROLLMENT=$(curl -fsS -X POST "$API/api/v1/source-servers/enrollments" -H "$AUTH" -H 'Content-Type: application/json' \
  -d "{\"name\":\"ci-runner\",\"platform_url\":\"$API\",\"allowed_roots\":[\"/srv/e2e-apps\"],\"host\":\"127.0.0.1\",\"restrict_from_ip\":\"127.0.0.1\"}")
COMMAND=$(printf '%s' "$ENROLLMENT" | python -c 'import json,sys; print(json.load(sys.stdin)["commands"]["curl"])')
EID=$(printf '%s' "$ENROLLMENT" | python -c 'import json,sys; print(json.load(sys.stdin)["id"])')

echo "== Running the enrollment command exactly as an admin would:"
echo "   $COMMAND"
bash -c "$COMMAND"

echo "== Checking the result"
STATUS=$(curl -fsS "$API/api/v1/source-servers/enrollments/$EID" -H "$AUTH")
echo "$STATUS"
printf '%s' "$STATUS" | python -c 'import json,sys; d=json.load(sys.stdin); assert d["status"]=="completed", d'

SERVERS=$(curl -fsS "$API/api/v1/source-servers" -H "$AUTH")
SID=$(printf '%s' "$SERVERS" | python -c '
import json,sys
s=json.load(sys.stdin)[0]
assert s["name"]=="ci-runner" and s["username"]=="cmp-discovery" and s["last_test_status"]=="ok", s
assert s["host_key_fingerprint"].startswith("SHA256:"), s
print(s["id"])')

curl -fsS -X POST "$API/api/v1/source-servers/$SID/discover" -H "$AUTH" -H 'Content-Type: application/json' -d '{}' >/dev/null
curl -fsS "$API/api/v1/source-servers/$SID/containers" -H "$AUTH" | python -c '
import json,sys
names=[c["name"] for c in json.load(sys.stdin)]
assert "e2e-web" in names, names
print("discovered:", names)'

# Re-running the same (now used) command must fail cleanly, and the account must be key-only.
if OUT=$(bash -c "$COMMAND" 2>&1); then echo "used command should not run again: $OUT"; exit 1; fi
printf '%s\n' "$OUT" | grep -q "used or expired enrollment" || { echo "no clear error for a used command: $OUT"; exit 1; }
echo "used command refused with: $OUT"
# The platform runs on this machine: the key also accepts the local Docker networks (the default bridge here).
sudo grep docker-to-openshift ~cmp-discovery/.ssh/authorized_keys | grep -q '^from="127.0.0.1,[^"]*172\.17\.0\.0/16[^"]*",no-port-forwarding'
id -nG cmp-discovery | grep -qw docker

echo "== Enrollment end-to-end test passed"
