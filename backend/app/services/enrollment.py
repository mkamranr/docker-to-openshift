"""One-command enrollment of Docker servers.

Flow:
1. An admin creates an enrollment. The platform generates a per-server ed25519 key pair (private key in
   the encrypted secret store) and a single-use token that is stored only as a keyed hash.
2. The admin runs ``curl -sSL <platform>/api/v1/enroll/<token>/script | sudo bash`` on the server.
   The script creates the ``cmp-discovery`` account, grants docker access, installs the platform's
   public key and reports the server's own SSH host keys back to the platform.
3. The platform connects to the server. The host key it is shown must be one of the keys the server
   reported about itself, so the host key is verified (no trust on first use). Then it runs
   ``docker version`` with the new key and registers the server.

Servers that cannot reach the platform over HTTP print an *enrollment code* instead, which the admin
pastes into the UI; it carries the same data and the token.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import secrets
import shlex
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.connectors.docker_source import SourceError
from app.connectors.ssh import SSHAuthError, SSHError
from app.core.config import Settings
from app.core.security import Crypto
from app.models.entities import ServerEnrollment, SourceServer
from app.services.stores import SecretStore

ENROLL_USER = "cmp-discovery"
KEY_COMMENT = "docker-to-openshift"
TOKEN_TTL = timedelta(minutes=30)
HOST_KEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,3}$")
PLATFORM_URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?$|^https?://\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?$")
SAFE_TEXT_RE = re.compile(r"[^A-Za-z0-9.\-_+ ]")


class EnrollmentError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code = status, code


@dataclass
class Report:
    """What the enrollment script reports about the server."""

    host_keys: list[str]
    ssh_port: int = 22
    hostname: str | None = None
    docker_version: str | None = None


# --------------------------------------------------------------------- creation
def generate_key_pair() -> tuple[str, str]:
    """Return (OpenSSH private key PEM, ``ssh-ed25519 AAAA… docker-to-openshift`` public key line)."""
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption()).decode()
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return private, f"{public} {KEY_COMMENT}"


def normalize_platform_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not PLATFORM_URL_RE.match(url):
        raise ValueError("platform_url must be the scheme and host of the platform, e.g. https://cmp.example.com:8443")
    return url


def check_ip(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    return str(ipaddress.ip_address(value.strip()))


def create_enrollment(db: Session, crypto: Crypto, *, name: str, platform_url: str, allowed_roots: list[str],
                      host_override: str | None, restrict_from_ip: str | None,
                      created_by: Any) -> tuple[ServerEnrollment, str]:
    """Create an enrollment and return it with the plaintext token (shown once, stored hashed)."""
    private, public = generate_key_pair()
    token = secrets.token_urlsafe(32)
    ref = SecretStore(db, crypto, None).put(f"source_server/{name}/ssh_key",
                                            json.dumps({"private_key": private, "passphrase": None}))
    enrollment = ServerEnrollment(
        name=name, token_hash=crypto.hash_token(token), platform_url=platform_url, host_override=host_override,
        allowed_roots=allowed_roots, restrict_from_ip=restrict_from_ip, username=ENROLL_USER, public_key=public,
        key_secret_ref=ref, status="pending", created_by=created_by,
        expires_at=datetime.now(timezone.utc) + TOKEN_TTL,
    )
    db.add(enrollment)
    db.flush()
    return enrollment, token


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def refresh_status(e: ServerEnrollment) -> str:
    if e.status == "pending" and _aware(e.expires_at) <= datetime.now(timezone.utc):
        e.status, e.message = "expired", "The enrollment command expired. Create a new one."
    return e.status


def find_by_token(db: Session, crypto: Crypto, token: str) -> ServerEnrollment:
    """The pending, unexpired enrollment for *token*. Anything else looks the same: not found."""
    if not token or len(token) > 200:
        raise EnrollmentError(404, "not_found", "unknown or expired enrollment")
    e = db.scalar(select(ServerEnrollment).where(ServerEnrollment.token_hash == crypto.hash_token(token)))
    if e is None or refresh_status(e) != "pending":
        raise EnrollmentError(404, "not_found", "unknown, used or expired enrollment: create a new one in the platform")
    return e


def commands(platform_url: str, token: str) -> dict[str, str]:
    url = f"{platform_url}/api/v1/enroll/{token}/script"
    return {
        "script_url": url,
        # No -f: on an unknown/used/expired token the platform answers with a script that prints why and exits 1.
        "curl": f"curl -sSL {shlex.quote(url)} | sudo bash",
        "wget": f"wget -qO- --content-on-error {shlex.quote(url)} | sudo bash",
    }


def enrollment_out(e: ServerEnrollment) -> dict[str, Any]:
    return {
        "id": str(e.id), "name": e.name, "status": refresh_status(e), "message": e.message,
        "host_override": e.host_override, "allowed_roots": e.allowed_roots or [],
        "restrict_from_ip": e.restrict_from_ip, "username": e.username,
        "server_id": str(e.server_id) if e.server_id else None,
        "expires_at": _aware(e.expires_at).isoformat(),
        "completed_at": _aware(e.completed_at).isoformat() if e.completed_at else None,
    }


# ----------------------------------------------------------------------- script
def render_script(e: ServerEnrollment, token: str) -> str:
    values = {
        "PLATFORM_URL": e.platform_url,
        "TOKEN": token,
        "SERVER_NAME": e.name,
        "USER_NAME": e.username,
        "KEY_OPTIONS": "no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty",
        "PUBLIC_KEY": e.public_key,
        "FROM_IP": e.restrict_from_ip or "",
        "KEY_COMMENT": KEY_COMMENT,
    }
    script = SCRIPT_TEMPLATE
    for k, v in values.items():
        script = script.replace(f"@@{k}@@", shlex.quote(v))
    roots = " ".join(shlex.quote(r) for r in (e.allowed_roots or []))
    return script.replace("@@ROOTS@@", roots)


# ------------------------------------------------------------------- completion
def parse_report(data: Any) -> Report:
    if not isinstance(data, dict):
        raise EnrollmentError(422, "invalid_report", "the enrollment report is not a JSON object")
    keys = data.get("host_keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 10:
        raise EnrollmentError(422, "invalid_report", "the server reported no SSH host keys")
    clean: list[str] = []
    for k in keys:
        if not isinstance(k, str):
            raise EnrollmentError(422, "invalid_report", "invalid SSH host key in the report")
        k = " ".join(k.split()[:2])
        if not HOST_KEY_RE.match(k) or len(k) > 2000:
            raise EnrollmentError(422, "invalid_report", "invalid SSH host key in the report")
        clean.append(k)
    port = data.get("ssh_port", 22)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        port = 22

    def text(v: Any) -> str | None:
        return SAFE_TEXT_RE.sub("", v)[:100] or None if isinstance(v, str) else None

    return Report(host_keys=clean, ssh_port=port, hostname=text(data.get("hostname")),
                  docker_version=text(data.get("docker_version")))


def host_key_fingerprint(line: str) -> str:
    try:
        blob = base64.b64decode(line.split()[1], validate=True)
    except (binascii.Error, IndexError) as exc:
        raise EnrollmentError(422, "invalid_report", "invalid SSH host key in the report") from exc
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def decode_code(code: str) -> tuple[str, dict]:
    """An enrollment code is base64 JSON: the report plus ``token``."""
    try:
        data = json.loads(base64.b64decode("".join(code.split()), validate=True))
    except (binascii.Error, ValueError) as exc:
        raise EnrollmentError(422, "invalid_code", "this is not a valid enrollment code") from exc
    if not isinstance(data, dict) or not isinstance(data.get("token"), str):
        raise EnrollmentError(422, "invalid_code", "this is not a valid enrollment code")
    return data.pop("token"), data


def complete(db: Session, crypto: Crypto, settings: Settings, e: ServerEnrollment, report: Report, host: str,
             scanner: Callable[[str, int, float], tuple[str, str]], connector_factory: Callable) -> SourceServer:
    """Verify the host key, test SSH + docker with the generated key, then register the server.

    Failures leave the enrollment pending (with a message) so the command can simply be run again
    after fixing the cause, until it expires.
    """
    def fail(status: int, code: str, message: str) -> EnrollmentError:
        e.message = message
        return EnrollmentError(status, code, message)

    if db.scalar(select(SourceServer).where(SourceServer.name == e.name)):
        raise fail(409, "conflict", f"a server named {e.name!r} already exists")
    reported = {host_key_fingerprint(k) for k in report.host_keys}
    try:
        _, presented = scanner(host, report.ssh_port, settings.ssh_connect_timeout_seconds)
    except SSHError as exc:
        raise fail(502, "unreachable", f"the platform cannot reach {host}:{report.ssh_port} over SSH ({exc}). "
                   "Check the address and firewall, then run the command again.") from exc
    if presented not in reported:
        raise fail(422, "host_key_mismatch",
                   f"{host}:{report.ssh_port} presented host key {presented}, which is not one of the keys this "
                   "server reported. The address may point to a different machine; set the server address "
                   "explicitly and try again.")

    server = SourceServer(name=e.name, host=host, port=report.ssh_port, username=e.username,
                          auth_secret_ref=e.key_secret_ref, host_key_fingerprint=presented,
                          allowed_roots=e.allowed_roots or [], use_sudo=False, enabled=True)
    try:
        with connector_factory(server, SecretStore(db, crypto, None), settings) as conn:
            version = conn.docker_version()
    except SSHAuthError as exc:
        hint = (f" The key only accepts logins from {e.restrict_from_ip}; if the platform reaches this server from "
                "another address (NAT, or a container network when the platform runs on this server), add the "
                "server again without the 'only accept from' option." if e.restrict_from_ip else
                " Check that sshd allows public-key logins for this account (AllowUsers/AllowGroups, "
                "AuthorizedKeysFile) and look at the sshd log on the server.")
        raise fail(502, exc.code, f"SSH to {host}:{report.ssh_port} as {e.username} was refused: {exc}.{hint}") from exc
    except (SSHError, SourceError, ValueError) as exc:
        raise fail(502, getattr(exc, "code", "test_failed"),
                   f"SSH to {host}:{report.ssh_port} as {e.username} failed: {exc}") from exc
    server_part = version.get("Server") if isinstance(version, dict) else None
    server_v = server_part.get("Version") if isinstance(server_part, dict) else None
    server.last_test_status, server.last_test_message = "ok", f"Docker server {server_v or 'unknown version'}"
    db.add(server)
    db.flush()
    e.status, e.server_id, e.completed_at = "completed", server.id, datetime.now(timezone.utc)
    e.message = f"Connected: {report.hostname or host}, Docker {server_v or 'unknown version'}"
    return server


# The enrollment script. @@NAME@@ placeholders are replaced with shell-quoted values by render_script.
SCRIPT_TEMPLATE = r"""#!/usr/bin/env bash
# Docker to OpenShift: connect this Docker server to the migration platform.
#
# What this does (and nothing else):
#   1. creates the account @@USER_NAME@@ (no password, cannot log in interactively)
#   2. adds it to the docker group so it can run read-only docker commands
#   3. gives it read access to the Compose directories
#   4. installs the platform's SSH public key for it
#   5. reports this server's SSH host keys to the platform, which verifies them when connecting
#
# Remove later with:  userdel -r @@USER_NAME@@
set -euo pipefail

PLATFORM_URL=@@PLATFORM_URL@@
TOKEN=@@TOKEN@@
SERVER_NAME=@@SERVER_NAME@@
USER_NAME=@@USER_NAME@@
KEY_OPTIONS=@@KEY_OPTIONS@@
PUBLIC_KEY=@@PUBLIC_KEY@@
FROM_IP=@@FROM_IP@@
KEY_COMMENT=@@KEY_COMMENT@@
ROOTS=(@@ROOTS@@)

ok()   { printf '  \033[32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m[warning]\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m[failed]\033[0m %s\n' "$*" >&2; exit 1; }

printf '\nConnecting this server to Docker to OpenShift as "%s"\n\n' "$SERVER_NAME"

[ "$(id -u)" -eq 0 ] || fail "run this as root, for example: curl ... | sudo bash"
command -v docker >/dev/null 2>&1 || fail "docker is not installed on this server"
docker info >/dev/null 2>&1 || fail "the docker daemon is not running (docker info failed)"
ls /etc/ssh/ssh_host_*_key.pub >/dev/null 2>&1 || fail "no SSH host keys in /etc/ssh: is openssh-server installed?"
getent group docker >/dev/null 2>&1 || fail "there is no docker group on this server"
ok "docker and sshd found"

# 1. account
if ! id "$USER_NAME" >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --create-home --shell /bin/sh --comment "Docker to OpenShift discovery" "$USER_NAME"
  else
    adduser -S -D -s /bin/sh -g "Docker to OpenShift discovery" "$USER_NAME"
  fi
  ok "created account $USER_NAME"
else
  ok "account $USER_NAME already exists"
fi
# '*' = no password but not locked: key login works, password login never does.
usermod -p '*' "$USER_NAME" 2>/dev/null || true
HOME_DIR=$(getent passwd "$USER_NAME" | cut -d: -f6)
GROUP_NAME=$(id -gn "$USER_NAME")
if [ ! -d "$HOME_DIR" ]; then
  install -d -m 755 -o "$USER_NAME" -g "$GROUP_NAME" "$HOME_DIR"
fi

# 2. docker access
if command -v usermod >/dev/null 2>&1; then usermod -aG docker "$USER_NAME"; else addgroup "$USER_NAME" docker; fi
ok "added $USER_NAME to the docker group"

# 3. Compose directories
for root in "${ROOTS[@]}"; do
  if [ ! -d "$root" ]; then
    warn "Compose directory $root does not exist on this server"
  elif command -v setfacl >/dev/null 2>&1; then
    setfacl -R -m "u:$USER_NAME:rX" "$root" && setfacl -R -d -m "u:$USER_NAME:rX" "$root"
    ok "read access to $root"
  elif su -s /bin/sh -c "test -r '$root' && test -x '$root'" "$USER_NAME" 2>/dev/null; then
    ok "$root is already readable"
  else
    warn "setfacl is not installed: give $USER_NAME read access to $root yourself (install the acl package and run this again)"
  fi
done

# 4. platform key (replaces an earlier platform key, keeps everything else)
SSH_DIR="$HOME_DIR/.ssh"
AUTH_FILE="$SSH_DIR/authorized_keys"
install -d -m 700 -o "$USER_NAME" -g "$GROUP_NAME" "$SSH_DIR"
touch "$AUTH_FILE"
TMP_FILE=$(mktemp)
if [ -n "$FROM_IP" ]; then
  FROM_LIST="$FROM_IP"
  # When the platform runs on this very server, its container connects from a Docker network address,
  # not from the server's own IP: also accept the key from loopback and the local Docker networks.
  # (grep reads all its input, not -q: an early exit would SIGPIPE the producers and fail under pipefail)
  LOCAL_IPS=$({ ip -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1; hostname -I 2>/dev/null | tr ' ' '\n'; } || true)
  if printf '%s\n' "$LOCAL_IPS" | grep -xF "$FROM_IP" >/dev/null; then
    SUBNETS=$({ docker network ls -q 2>/dev/null | while read -r net; do
      docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$net" 2>/dev/null
    done | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' | sort -u | paste -sd, -; } || true)
    [ "$FROM_IP" = "127.0.0.1" ] || FROM_LIST="$FROM_LIST,127.0.0.1"
    FROM_LIST="$FROM_LIST${SUBNETS:+,$SUBNETS}"
    ok "the platform runs on this server: its key is also accepted from the local Docker networks"
  fi
  AUTHORIZED_KEY="from=\"$FROM_LIST\",$KEY_OPTIONS $PUBLIC_KEY"
else
  AUTHORIZED_KEY="$KEY_OPTIONS $PUBLIC_KEY"
fi
grep -v " $KEY_COMMENT\$" "$AUTH_FILE" > "$TMP_FILE" || true
printf '%s\n' "$AUTHORIZED_KEY" >> "$TMP_FILE"
install -m 600 -o "$USER_NAME" -g "$GROUP_NAME" "$TMP_FILE" "$AUTH_FILE"
rm -f "$TMP_FILE"
ok "installed the platform's SSH key"

if command -v sshd >/dev/null 2>&1; then
  SSHD_CONFIG=$(sshd -T 2>/dev/null || true)
  if printf '%s\n' "$SSHD_CONFIG" | grep -qiE '^(allowusers|allowgroups) '; then
    warn "sshd restricts logins with AllowUsers/AllowGroups: make sure $USER_NAME is allowed"
  fi
  SSH_PORT=$(printf '%s\n' "$SSHD_CONFIG" | awk '$1=="port"{print $2; exit}')
fi
SSH_PORT=${SSH_PORT:-22}

# 5. report to the platform
HOST_KEYS=""
for f in /etc/ssh/ssh_host_*_key.pub; do
  line=$(awk '{print $1" "$2}' "$f")
  HOST_KEYS="$HOST_KEYS${HOST_KEYS:+,}\"$line\""
done
HOSTNAME_SAFE=$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9.-')
DOCKER_VERSION=$(docker version --format '{{.Server.Version}}' 2>/dev/null | tr -cd 'A-Za-z0-9.+-')
REPORT="{\"host_keys\":[$HOST_KEYS],\"ssh_port\":$SSH_PORT,\"hostname\":\"$HOSTNAME_SAFE\",\"docker_version\":\"$DOCKER_VERSION\""

URL="$PLATFORM_URL/api/v1/enroll/$TOKEN/complete"
RESPONSE=""
SENT=0
if command -v curl >/dev/null 2>&1; then
  if RESPONSE=$(curl -sS --max-time 90 -X POST -H 'Content-Type: application/json' --data "$REPORT}" "$URL" 2>&1); then SENT=1; fi
elif command -v wget >/dev/null 2>&1; then
  if RESPONSE=$(wget -qO- --timeout=90 --content-on-error --header='Content-Type: application/json' --post-data="$REPORT}" "$URL" 2>&1); then SENT=1; fi
  case "$RESPONSE" in *'"error"'*) SENT=1 ;; esac
fi

if [ "$SENT" = 1 ] && printf '%s' "$RESPONSE" | grep -q '"status":"completed"'; then
  printf '\n\033[32mConnected.\033[0m "%s" is now registered in the platform. You can close this window.\n\n' "$SERVER_NAME"
  exit 0
fi
if [ "$SENT" = 1 ] && printf '%s' "$RESPONSE" | grep -q '"error"'; then
  MESSAGE=$(printf '%s' "$RESPONSE" | sed -n 's/.*"message":"\([^"]*\)".*/\1/p')
  printf '\n\033[31mThe platform could not finish the connection:\033[0m\n  %s\n\n' "${MESSAGE:-$RESPONSE}" >&2
  printf 'Fix the cause and run the same command again (it is safe to repeat).\n\n' >&2
  exit 1
fi

CODE=$(printf '%s,"token":"%s"}' "$REPORT" "$TOKEN" | base64 | tr -d '\n')
printf '\n\033[33mThis server could not reach the platform at %s.\033[0m\n' "$PLATFORM_URL"
printf 'The server is prepared. To finish, paste this enrollment code into the platform\n'
printf '(Add server dialog > "Server cannot reach the platform?"):\n\n%s\n\n' "$CODE"
"""
