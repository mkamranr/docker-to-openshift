"""Active Directory sign-in without a directory service account.

The user's own credentials are the bind: `user@domain` (UPN) and the password they typed. A successful bind is
the authentication. With that same connection the user's own entry is read for the display name (any
authenticated user can read their own object). No AD password is stored, logged or sent anywhere else.

Security notes:
* An empty password would make a *successful anonymous* ("unauthenticated") bind on many servers: refused here.
* The username is reduced to a sAMAccountName and checked against a strict pattern; LDAP filter values are escaped.
* LDAPS / StartTLS always verify the server certificate (the CA from the settings, or the system trust store).
  Plain LDAP sends the password unencrypted and must be allowed explicitly by the administrator.
"""

from __future__ import annotations

import re
import ssl
from dataclasses import dataclass
from typing import Callable, Protocol

from ldap3 import FIRST, NONE, SIMPLE, Connection, Server, ServerPool, Tls
from ldap3.core.exceptions import LDAPBindError, LDAPException, LDAPSocketOpenError, LDAPStartTLSError
from ldap3.utils.conv import escape_filter_chars

SECURITY_MODES = ("ldaps", "starttls", "plain")
_SAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")  # sAMAccountName (AD allows 20; be lenient, not loose)
_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
_DOMAIN = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+$")


@dataclass(frozen=True)
class DirectoryConfig:
    hosts: tuple[str, ...]
    domain: str
    security: str = "ldaps"
    port: int | None = None
    allow_plain: bool = False
    ca_cert_pem: str | None = None
    netbios: str | None = None
    base_dn: str | None = None
    timeout_seconds: int = 10

    @property
    def effective_port(self) -> int:
        return self.port or (636 if self.security == "ldaps" else 389)

    @property
    def search_base(self) -> str:
        return self.base_dn or ",".join(f"DC={p}" for p in self.domain.split("."))


@dataclass(frozen=True)
class DirectoryUser:
    username: str  # lower-case sAMAccountName: the app user name
    display_name: str | None
    email: str | None


class DirectoryError(Exception):
    """`code`: invalid_credentials | invalid_username | not_configured | unavailable | tls_error | refused"""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


class _Bound(Protocol):
    def search(self, *a, **kw) -> bool: ...
    def unbind(self) -> bool: ...
    entries: list


Connect = Callable[["DirectoryConfig", str, str], _Bound]


def validate_config(cfg: DirectoryConfig) -> list[str]:
    """Problems that make the configuration unusable (shown in Settings)."""
    errors = []
    if not cfg.hosts:
        errors.append("enter at least one domain controller host name")
    errors += [f"`{h}` is not a host name" for h in cfg.hosts if not _HOST.match(h)]
    if not _DOMAIN.match(cfg.domain or ""):
        errors.append("domain must look like corp.example.com")
    if cfg.security not in SECURITY_MODES:
        errors.append("security must be ldaps, starttls or plain")
    if cfg.security == "plain" and not cfg.allow_plain:
        errors.append("plain LDAP sends passwords unencrypted: confirm it explicitly or use LDAPS/StartTLS")
    if cfg.port is not None and not 1 <= cfg.port <= 65535:
        errors.append("port must be 1-65535")
    if cfg.ca_cert_pem and "-----BEGIN CERTIFICATE-----" not in cfg.ca_cert_pem:
        errors.append("the CA certificate must be PEM (-----BEGIN CERTIFICATE-----)")
    if cfg.netbios and not re.fullmatch(r"[A-Za-z0-9\-]{1,15}", cfg.netbios):
        errors.append("NetBIOS name: up to 15 letters, digits or '-'")
    return errors


def account_name(cfg: DirectoryConfig, typed: str) -> str:
    """`alice`, `alice@corp.example.com` or `CORP\\alice` -> `alice`. Other domains are refused."""
    t = typed.strip()
    if "\\" in t:
        dom, _, sam = t.partition("\\")
        allowed = {cfg.domain.split(".")[0].lower()} | ({cfg.netbios.lower()} if cfg.netbios else set())
        if dom.lower() not in allowed:
            raise DirectoryError("invalid_username", "unknown domain in the user name")
    elif "@" in t:
        sam, _, dom = t.partition("@")
        if dom.lower() != cfg.domain.lower():
            raise DirectoryError("invalid_username", "unknown domain in the user name")
    else:
        sam = t
    if not _SAM.match(sam):
        raise DirectoryError("invalid_username", "invalid user name")
    return sam


def _tls(cfg: DirectoryConfig) -> Tls:
    kwargs: dict = {"validate": ssl.CERT_REQUIRED, "version": ssl.PROTOCOL_TLS_CLIENT}
    if cfg.ca_cert_pem:
        kwargs["ca_certs_data"] = cfg.ca_cert_pem
    return Tls(**kwargs)


def ldap_connect(cfg: DirectoryConfig, user: str, password: str) -> Connection:
    """Real connection: bind as `user` (UPN) against the first reachable domain controller."""
    use_ssl = cfg.security == "ldaps"
    tls = _tls(cfg) if cfg.security in ("ldaps", "starttls") else None
    servers = [Server(h, port=cfg.effective_port, use_ssl=use_ssl, tls=tls, get_info=NONE,
                      connect_timeout=cfg.timeout_seconds) for h in cfg.hosts]
    pool = ServerPool(servers, FIRST, active=1, exhaust=True)
    conn = Connection(pool, user=user, password=password, authentication=SIMPLE, auto_bind=False,
                      receive_timeout=cfg.timeout_seconds, raise_exceptions=False, read_only=True)
    conn.open()
    if cfg.security == "starttls" and not conn.start_tls():
        raise LDAPStartTLSError("StartTLS failed")
    if not conn.bind():
        desc = (conn.result or {}).get("description", "")
        conn.unbind()
        raise LDAPBindError(desc or "bind failed")
    return conn


def authenticate(cfg: DirectoryConfig, typed_username: str, password: str, *,
                 connect: Connect = ldap_connect) -> DirectoryUser:
    """Bind as the user; return their profile. Raises DirectoryError."""
    problems = validate_config(cfg)
    if problems:
        raise DirectoryError("not_configured", "; ".join(problems))
    if not password or not password.strip():  # empty password = anonymous bind "success"
        raise DirectoryError("invalid_credentials", "invalid username or password")
    sam = account_name(cfg, typed_username)
    upn = f"{sam}@{cfg.domain}"
    try:
        conn = connect(cfg, upn, password)
    except LDAPBindError as exc:
        text = str(exc).lower().replace(" ", "")
        if "invalidcredentials" in text or "bindfailed" in text:
            raise DirectoryError("invalid_credentials", "invalid username or password") from None
        raise DirectoryError("refused", "the directory refused the sign-in") from None
    except (LDAPStartTLSError, ssl.SSLError) as exc:
        raise DirectoryError("tls_error", f"TLS to the directory failed ({type(exc).__name__}); "
                             "check the CA certificate and the host name") from None
    except LDAPSocketOpenError as exc:
        msg = str(exc).lower()
        if "certificate" in msg or "ssl" in msg:
            raise DirectoryError("tls_error", "TLS to the directory failed: the server certificate is not trusted "
                                 "or does not match the host name") from None
        raise DirectoryError("unavailable", "cannot reach the domain controller(s)") from None
    except LDAPException as exc:
        raise DirectoryError("unavailable", f"directory error ({type(exc).__name__})") from None
    display = email = None
    try:
        conn.search(cfg.search_base, f"(&(objectClass=user)(sAMAccountName={escape_filter_chars(sam)}))",
                    attributes=["displayName", "mail"], size_limit=1)
        if conn.entries:
            display = _first(conn.entries[0], "displayName")
            email = _first(conn.entries[0], "mail")
    except LDAPException:
        pass  # the bind already authenticated the user; the profile is optional
    finally:
        try:
            conn.unbind()
        except LDAPException:
            pass
    return DirectoryUser(username=sam.lower(), display_name=display, email=email)


def _first(entry, attr: str) -> str | None:
    try:
        v = entry[attr].value
    except (KeyError, IndexError, AttributeError, LDAPException):  # missing attribute
        return None
    if isinstance(v, list):
        v = v[0] if v else None
    return str(v)[:255] if v else None
