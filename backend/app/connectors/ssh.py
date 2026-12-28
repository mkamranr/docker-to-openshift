"""SSH transport for the Docker source connector (spec §7A.1).

* Host keys are verified against an administrator-registered SHA256 fingerprint.
  Unknown or mismatching keys are rejected — there is no trust-on-first-use.
* Public-key authentication only; private keys come from the encrypted secret store.
* Commands are argv lists, each argument shell-quoted. Callers never pass shell text.
* Output size and wall-clock time are bounded.
"""

from __future__ import annotations

import base64
import hashlib
import io
import shlex
import socket
import time
from dataclasses import dataclass

import paramiko
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization


class SSHError(Exception):
    code = "ssh_error"


class HostKeyNotRegistered(SSHError):
    code = "host_key_not_registered"


class HostKeyMismatch(SSHError):
    code = "host_key_mismatch"

    def __init__(self, presented: str, expected: str):
        super().__init__(f"host key mismatch: presented {presented}, expected {expected}")
        self.presented = presented


class SSHConnectError(SSHError):
    code = "connection_failed"


class SSHAuthError(SSHError):
    code = "authentication_failed"


class SSHTimeout(SSHError):
    code = "timeout"


class OutputTooLarge(SSHError):
    code = "output_too_large"


@dataclass
class CommandResult:
    exit_code: int
    stdout: bytes
    stderr: bytes


def key_fingerprint(key: paramiko.PKey) -> str:
    """OpenSSH-style fingerprint: ``SHA256:<base64 without padding>``."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def _diagnose_key(text: str, passphrase: str | None) -> str:
    """Actionable reason for a rejected key. Never includes key material."""
    head = text.lstrip()[:80]
    if head.startswith("PuTTY-User-Key-File"):
        return ("PuTTY .ppk keys are not supported: convert with `puttygen key.ppk -O private-openssh -o key` "
                "or PuTTYgen > Conversions > Export OpenSSH key")
    if head.startswith(("ssh-", "ecdsa-sha2-")) or "PUBLIC KEY" in head:
        return "this is a public key; paste the private key (the file without .pub)"
    if "DSA PRIVATE KEY" in head:
        return "DSA keys are not supported; use an ed25519, ECDSA or RSA key"
    if "-----BEGIN" not in head:
        return "not a PEM/OpenSSH private key (it must start with -----BEGIN ... PRIVATE KEY-----)"
    if "ENCRYPTED" in text[:400] and not passphrase:
        return "the key is encrypted: enter its passphrase"
    return "invalid private key, or wrong passphrase"


def load_private_key(pem: str, passphrase: str | None = None) -> paramiko.PKey:
    """Load an OpenSSH or PEM (RSA/EC traditional, PKCS#8) private key: ed25519, ECDSA or RSA."""
    pem = pem.strip().replace("\r\n", "\n") + "\n"
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(pem), password=passphrase)
        except (paramiko.SSHException, ValueError):
            continue
    if "-----BEGIN PRIVATE KEY-----" in pem or "-----BEGIN ENCRYPTED PRIVATE KEY-----" in pem:
        # PKCS#8 (e.g. `openssl genpkey`): paramiko cannot read it; convert in memory to OpenSSH format.
        try:
            key = serialization.load_pem_private_key(pem.encode(), password=passphrase.encode() if passphrase else None)
            converted = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                          serialization.NoEncryption()).decode()
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise ValueError(_diagnose_key(pem, passphrase)) from None
        for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
            try:
                return cls.from_private_key(io.StringIO(converted))
            except (paramiko.SSHException, ValueError):
                continue
    raise ValueError(_diagnose_key(pem, passphrase))


def _start_transport(host: str, port: int, timeout: float) -> paramiko.Transport:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise SSHConnectError(f"cannot connect to {host}:{port}: {exc.strerror or exc}") from exc
    transport = paramiko.Transport(sock)
    transport.banner_timeout = timeout
    transport.handshake_timeout = timeout
    try:
        transport.start_client(timeout=timeout)
    except (paramiko.SSHException, OSError, EOFError) as exc:
        transport.close()
        raise SSHConnectError(f"SSH handshake with {host}:{port} failed: {exc}") from exc
    return transport


def scan_host_key(host: str, port: int = 22, timeout: float = 10.0) -> tuple[str, str]:
    """Return (key type, fingerprint) presented by the server. Does not authenticate or trust it."""
    transport = _start_transport(host, port, timeout)
    try:
        key = transport.get_remote_server_key()
        return key.get_name(), key_fingerprint(key)
    finally:
        transport.close()


class SSHRunner:
    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        pkey: paramiko.PKey,
        expected_fingerprint: str | None,
        *,
        connect_timeout: float = 10.0,
        max_output_bytes: int = 64 * 1024 * 1024,
    ):
        self.host, self.port, self.username = host, port, username
        self.pkey = pkey
        self.expected_fingerprint = expected_fingerprint
        self.connect_timeout = connect_timeout
        self.max_output_bytes = max_output_bytes
        self._transport: paramiko.Transport | None = None

    def __enter__(self) -> SSHRunner:
        self.connect()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def connect(self) -> None:
        if not self.expected_fingerprint:
            raise HostKeyNotRegistered("no host key fingerprint registered for this server")
        transport = _start_transport(self.host, self.port, self.connect_timeout)
        try:
            presented = key_fingerprint(transport.get_remote_server_key())
            if presented != self.expected_fingerprint:
                raise HostKeyMismatch(presented, self.expected_fingerprint)
            try:
                transport.auth_publickey(self.username, self.pkey)
            except paramiko.AuthenticationException as exc:
                raise SSHAuthError(f"public key authentication failed for {self.username}") from exc
            except paramiko.SSHException as exc:
                raise SSHAuthError(f"authentication error: {exc}") from exc
            if not transport.is_authenticated():
                raise SSHAuthError("authentication incomplete")
        except Exception:
            transport.close()
            raise
        self._transport = transport

    def close(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None

    def run(self, argv: list[str], timeout: float = 120.0) -> CommandResult:
        if self._transport is None or not self._transport.is_active():
            raise SSHConnectError("SSH session is not connected")
        if not argv or any(("\x00" in a or "\n" in a) for a in argv):
            raise ValueError("invalid command arguments")
        command = shlex.join(argv)
        try:
            chan = self._transport.open_session(timeout=self.connect_timeout)
        except (paramiko.SSHException, OSError) as exc:
            raise SSHConnectError(f"cannot open session: {exc}") from exc
        stdout, stderr = bytearray(), bytearray()
        deadline = time.monotonic() + timeout
        try:
            chan.settimeout(timeout)
            chan.exec_command(command)
            while True:
                progressed = False
                while chan.recv_ready():
                    stdout += chan.recv(65536)
                    progressed = True
                while chan.recv_stderr_ready():
                    stderr += chan.recv_stderr(65536)
                    progressed = True
                if len(stdout) + len(stderr) > self.max_output_bytes:
                    raise OutputTooLarge(f"command output exceeded {self.max_output_bytes} bytes")
                if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                    break
                if time.monotonic() > deadline:
                    raise SSHTimeout(f"command timed out after {timeout:.0f}s")
                if not progressed:
                    time.sleep(0.005)
            exit_code = chan.recv_exit_status()
        except SSHError:
            raise
        except (socket.timeout, paramiko.SSHException, OSError) as exc:
            raise SSHConnectError(f"connection lost while running command: {exc}") from exc
        finally:
            chan.close()
        return CommandResult(exit_code, bytes(stdout), bytes(stderr))
