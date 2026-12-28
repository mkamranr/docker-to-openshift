"""Active Directory sign-in (bind as the user, no service account), user management and password rules.

The directory is ldap3's offline mock (MOCK_SYNC). It only accepts binds by DN, so the test `connect` maps the
UPN the app binds with to the user's DN; everything after the bind (profile lookup, errors) is the real code.
"""

from __future__ import annotations

import pytest
from ldap3 import MOCK_SYNC, OFFLINE_AD_2012_R2, Connection, Server
from ldap3.core.exceptions import LDAPBindError, LDAPSocketOpenError

from app.auth import directory as ad

from .test_api import ADMIN_PW, client, login, make_user  # noqa: F401  (fixture)

BASE = "DC=corp,DC=local"
USERS = {  # upn -> (dn, password, display name)
    "alice@corp.local": (f"CN=Alice Smith,OU=Staff,{BASE}", "alice-AD-pass-1", "Alice Smith"),
    "bob@corp.local": (f"CN=Bob Jones,OU=Staff,{BASE}", "bob-AD-pass-1", "Bob Jones"),
}
SETTINGS = {"enabled": True, "hosts": ["dc1.corp.local", "dc2.corp.local"], "security": "ldaps",
            "domain": "corp.local", "netbios": "CORP", "default_role": "viewer"}


def mock_directory():
    server = Server("dc1.corp.local", get_info=OFFLINE_AD_2012_R2)
    seed = Connection(server, user=f"CN=seed,{BASE}", password="x", client_strategy=MOCK_SYNC)
    for upn, (dn, pw, name) in USERS.items():
        sam = upn.split("@")[0]
        seed.strategy.add_entry(dn, {"objectClass": ["top", "person", "user"], "sAMAccountName": sam,
                                     "userPrincipalName": upn, "displayName": name, "mail": upn,
                                     "userPassword": pw})
    binds: list[str] = []

    def connect(cfg, upn, password):
        binds.append(upn)
        dn = USERS.get(upn, (f"CN=nobody,{BASE}",))[0]
        conn = Connection(server, user=dn, password=password, client_strategy=MOCK_SYNC)
        if not conn.bind():
            raise LDAPBindError("invalidCredentials")
        return conn

    return connect, binds


@pytest.fixture
def directory(client):  # noqa: F811
    connect, binds = mock_directory()
    client.app.state.directory_connect = connect
    admin = login(client, "admin", ADMIN_PW)
    return client, admin, binds


def _enable(c, admin, **over):
    r = c.put("/api/v1/admin/directory", headers=admin, json={**SETTINGS, **over})
    assert r.status_code == 200, r.text
    return r.json()


def test_settings_are_validated_and_only_for_admins(directory):
    c, admin, _ = directory
    eng = make_user(c, admin, "eng1", "migration_engineer")
    assert c.get("/api/v1/admin/directory", headers=eng).status_code == 403
    assert c.put("/api/v1/admin/directory", headers=eng, json=SETTINGS).status_code == 403
    bad = c.put("/api/v1/admin/directory", headers=admin, json={**SETTINGS, "hosts": []})
    assert bad.status_code == 422 and "domain controller" in bad.json()["error"]["message"]
    plain = c.put("/api/v1/admin/directory", headers=admin, json={**SETTINGS, "security": "plain"})
    assert plain.status_code == 422 and "unencrypted" in plain.json()["error"]["message"]
    ok = _enable(c, admin, security="plain", allow_plain=True)
    assert ok["effective_port"] == 389 and ok["search_base"] == BASE and ok["problems"] == []
    assert _enable(c, admin)["effective_port"] == 636
    # Saving a disabled, incomplete configuration is allowed (work in progress).
    assert c.put("/api/v1/admin/directory", headers=admin, json={"enabled": False, "hosts": []}).status_code == 200
    assert c.get("/api/v1/auth/options").json() == {"directory_enabled": False, "domain": None}


def test_connection_test_signs_in_as_the_typed_user_and_stores_nothing(directory):
    c, admin, binds = directory
    good = c.post("/api/v1/admin/directory/test", headers=admin, json={
        "settings": SETTINGS, "username": "alice", "password": "alice-AD-pass-1"}).json()
    assert good["ok"] and good["user"] == {"username": "alice", "display_name": "Alice Smith",
                                           "email": "alice@corp.local"}
    bad = c.post("/api/v1/admin/directory/test", headers=admin, json={
        "settings": SETTINGS, "username": "alice", "password": "wrong"}).json()
    assert bad == {"ok": False, "code": "invalid_credentials", "message": "invalid username or password"}
    assert binds == ["alice@corp.local", "alice@corp.local"]
    # Nothing saved by a test; no password in the audit trail.
    assert c.get("/api/v1/admin/directory", headers=admin).json()["enabled"] is False
    from sqlalchemy import create_engine, text
    engine = create_engine(f"sqlite:///{c.tmp_path / 'test.db'}")
    with engine.connect() as conn:
        rows = [str(tuple(r)) for r in conn.execute(text("SELECT * FROM audit_logs"))]
    engine.dispose()
    assert any("directory.test" in r for r in rows)
    assert not any("alice-AD-pass-1" in r or "wrong" in r.split("details")[-1] for r in rows)


def test_ad_user_signs_in_gets_the_default_role_and_the_admin_changes_it(directory):
    c, admin, binds = directory
    assert c.post("/api/v1/auth/login", json={"username": "alice", "password": "alice-AD-pass-1"}).status_code == 401
    assert binds == []  # directory disabled: never contacted
    _enable(c, admin)
    assert c.get("/api/v1/auth/options").json() == {"directory_enabled": True, "domain": "corp.local"}
    for typed in ("alice", "CORP\\alice", "alice@corp.local"):
        h = login(c, typed, "alice-AD-pass-1")
    me = c.get("/api/v1/auth/me", headers=h).json()
    assert me["username"] == "alice" and me["role"] == "viewer" and me["auth_source"] == "ad"
    assert me["display_name"] == "Alice Smith" and me["last_login_at"]
    users = {u["username"]: u for u in c.get("/api/v1/admin/users", headers=admin).json()}
    assert set(users) == {"admin", "alice"}  # one account, however the name was typed

    # The administrator changes the role; it takes effect at once (sessions revoked) and is kept on next sign-in.
    r = c.patch(f"/api/v1/admin/users/{me['id']}", headers=admin, json={"role": "migration_engineer"})
    assert r.status_code == 200 and r.json()["role"] == "migration_engineer"
    assert c.get("/api/v1/auth/me", headers=h).status_code == 401
    h = login(c, "alice", "alice-AD-pass-1")
    assert c.get("/api/v1/auth/me", headers=h).json()["role"] == "migration_engineer"

    # Disabled in the app -> refused even with the right AD password.
    assert c.patch(f"/api/v1/admin/users/{me['id']}", headers=admin, json={"is_active": False}).status_code == 200
    r = c.post("/api/v1/auth/login", json={"username": "alice", "password": "alice-AD-pass-1"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "account_disabled"


def test_ad_passwords_cannot_be_changed_in_the_app(directory):
    c, admin, _ = directory
    _enable(c, admin)
    h = login(c, "bob", "bob-AD-pass-1")
    r = c.post("/api/v1/auth/password", headers=h, json={"current_password": "bob-AD-pass-1",
                                                          "new_password": "a-new-password-123"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "password_managed_by_directory"
    bob = next(u for u in c.get("/api/v1/admin/users", headers=admin).json() if u["username"] == "bob")
    r = c.patch(f"/api/v1/admin/users/{bob['id']}", headers=admin, json={"password": "admin-chosen-pass-1"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "password_managed_by_directory"
    # There is no local password to fall back on.
    assert c.post("/api/v1/auth/login", json={"username": "bob", "password": "!directory"}).status_code == 401


def test_refusals(directory):
    c, admin, binds = directory
    _enable(c, admin)
    for typed, pw in (("alice", "wrong"), ("alice", "   "), ("alice)(objectClass=*", "x"),
                      ("alice@evil.example", "alice-AD-pass-1"), ("OTHER\\alice", "alice-AD-pass-1")):
        r = c.post("/api/v1/auth/login", json={"username": typed, "password": pw})
        assert r.status_code == 401, typed
    assert binds == ["alice@corp.local"]  # only the well-formed attempt reached the directory
    # A local account owns its name: an AD user with the same name cannot take it over.
    make_user(c, admin, "bob", "viewer")
    assert c.post("/api/v1/auth/login", json={"username": "CORP\\bob", "password": "bob-AD-pass-1"}).status_code == 401


def test_directory_down_keeps_local_admin_working(directory):
    c, admin, _ = directory
    _enable(c, admin)

    def down(cfg, upn, password):
        raise LDAPSocketOpenError("socket connection error while opening: [Errno 111] Connection refused")

    c.app.state.directory_connect = down
    r = c.post("/api/v1/auth/login", json={"username": "alice", "password": "alice-AD-pass-1"})
    assert r.status_code == 503 and r.json()["error"]["code"] == "directory_unavailable"
    assert login(c, "admin", ADMIN_PW)


def test_local_users_change_their_password_and_admin_rules(directory):
    c, admin, _ = directory
    h = make_user(c, admin, "carol", "viewer")
    url = "/api/v1/auth/password"
    assert c.post(url, headers=h, json={"current_password": "nope", "new_password": "carol-new-pass-123"}
                  ).json()["error"]["code"] == "wrong_password"
    assert c.post(url, headers=h, json={"current_password": "carol-password-123",
                                        "new_password": "short"}).status_code == 422
    assert c.post(url, headers=h, json={"current_password": "carol-password-123",
                                        "new_password": "carol-new-pass-123"}).status_code == 204
    assert c.get("/api/v1/auth/me", headers=h).status_code == 200  # this browser stays signed in
    assert c.post("/api/v1/auth/login", json={"username": "carol", "password": "carol-password-123"}).status_code == 401
    assert login(c, "carol", "carol-new-pass-123")
    # The administrator cannot lock themselves out.
    me = c.get("/api/v1/auth/me", headers=admin).json()
    assert c.patch(f"/api/v1/admin/users/{me['id']}", headers=admin, json={"role": "viewer"}
                   ).json()["error"]["code"] == "own_account"
    assert c.patch(f"/api/v1/admin/users/{me['id']}", headers=admin, json={"is_active": False}
                   ).json()["error"]["code"] == "own_account"
    # Only administrators manage users.
    carol = next(u for u in c.get("/api/v1/admin/users", headers=admin).json() if u["username"] == "carol")
    h = login(c, "carol", "carol-new-pass-123")
    assert c.patch(f"/api/v1/admin/users/{carol['id']}", headers=h, json={"role": "platform_admin"}).status_code == 403


def test_account_name_parsing():
    cfg = ad.DirectoryConfig(hosts=("dc1",), domain="corp.local", netbios="CORP")
    assert ad.account_name(cfg, "Alice") == "Alice"
    assert ad.account_name(cfg, "corp\\alice") == "alice"
    assert ad.account_name(cfg, "alice@CORP.LOCAL") == "alice"
    for bad in ("a*", "alice)(cn=*", "x@other.local", "OTHER\\x", ""):
        with pytest.raises(ad.DirectoryError):
            ad.account_name(cfg, bad)
