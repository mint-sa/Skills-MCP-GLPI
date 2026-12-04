"""
Entra ID sign-in for /mcp: the full OAuth flow as Claude runs it, against a
fake Entra ID (httpx.MockTransport) that signs real RS256 ID tokens.
"""

import base64
import hashlib
import secrets
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from src.auth import oauth_routes
from src.auth.entra_oauth import EntraClient, OAuthConfig, OAuthStore

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
GROUP = "81d31af0-ff28-4f05-be9c-3e0fb9d69ee0"
BASE = "https://mcp.example.test/glpi"
CLAUDE_CB = "https://claude.ai/api/mcp/auth_callback"

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWK = jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True) | {"kid": "k1", "use": "sig"}


def make_settings(**over):
    values = dict(
        oauth_public_base_url=BASE, oauth_signing_key="s" * 40,
        oauth_access_token_ttl=3600, oauth_refresh_token_ttl=86400,
        oauth_db_path=":memory:", oauth_allowed_redirect_uris=CLAUDE_CB,
        oauth_allow_loopback_redirect=True, entra_authority="https://login.microsoftonline.com",
        entra_tenant_id=TENANT, entra_client_id=CLIENT, entra_client_secret="x",
        entra_allowed_group_ids=GROUP, entra_graph_check=False,
    )
    values.update(over)
    return SimpleNamespace(**values)


class FakeEntra:
    """Enough of login.microsoftonline.com and Graph for the flow."""

    def __init__(self):
        self.codes = {}          # entra code -> (nonce, claims, code_challenge)
        self.graph_member = True
        self.graph_enabled_user = True

    def issue(self, authorize_url, **claims):
        q = parse_qs(urlparse(authorize_url).query)
        code = secrets.token_hex(8)
        self.codes[code] = (q["nonce"][0], claims, q["code_challenge"][0])
        return q["state"][0], code

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/discovery/v2.0/keys"):
            return httpx.Response(200, json={"keys": [JWK]})
        if url.endswith("/oauth2/v2.0/token"):
            form = parse_qs(request.content.decode())
            if form["grant_type"][0] == "client_credentials":
                return httpx.Response(200, json={"access_token": "graph", "expires_in": 3600})
            nonce, claims, challenge = self.codes.pop(form["code"][0])
            verifier = form["code_verifier"][0]
            calc = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            assert calc == challenge
            now = int(time.time())
            body = {"iss": f"https://login.microsoftonline.com/{TENANT}/v2.0", "aud": CLIENT,
                    "sub": "pairwise", "oid": "user-oid", "tid": TENANT, "nonce": nonce,
                    "iat": now, "exp": now + 3600, "preferred_username": "jvincent@mint.eco",
                    "name": "Julien"} | claims
            body = {k: v for k, v in body.items() if v is not None}
            token = jwt.encode(body, KEY, algorithm="RS256", headers={"kid": "k1"})
            return httpx.Response(200, json={"id_token": token, "access_token": "unused"})
        if "/checkMemberGroups" in url:
            return httpx.Response(200, json={"value": [GROUP] if self.graph_member else []})
        if "graph.microsoft.com/v1.0/users/" in url:
            return httpx.Response(200, json={"accountEnabled": self.graph_enabled_user})
        return httpx.Response(404)


def build(**over):
    fake = FakeEntra()
    s = make_settings(**over)
    cfg = OAuthConfig.from_settings(s)
    entra = EntraClient(cfg, http=httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)))
    server = oauth_routes.init_oauth(s, store=OAuthStore(":memory:"), entra=entra)
    assert server is not None

    app = FastAPI()
    app.include_router(oauth_routes.router)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.url.path.startswith("/mcp"):
            refused = oauth_routes.check_mcp_request(request, over.get("legacy"))
            if refused is not None:
                return refused
        return await call_next(request)

    @app.post("/mcp")
    async def mcp(request: Request):
        return {"user": request.state.mcp_user}

    wrapped = oauth_routes.StripPrefixMiddleware(app, "/glpi")
    return TestClient(wrapped, base_url="https://mcp.example.test"), fake


def pkce():
    v = secrets.token_urlsafe(40)
    c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    return v, c


def sign_in(client, fake, redirect=CLAUDE_CB, **claims):
    reg = client.post("/glpi/register", json={"redirect_uris": [redirect], "client_name": "Claude"})
    assert reg.status_code == 201, reg.text
    cid = reg.json()["client_id"]
    verifier, challenge = pkce()
    r = client.get("/glpi/authorize", params={
        "response_type": "code", "client_id": cid, "redirect_uri": redirect,
        "code_challenge": challenge, "code_challenge_method": "S256",
        "state": "claude-state", "scope": "mcp", "resource": f"{BASE}/mcp"},
        follow_redirects=False)
    assert r.status_code == 302, r.text
    assert r.headers["location"].startswith(f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize")
    state, code = fake.issue(r.headers["location"], **claims)
    cb = client.get("/glpi/oauth/callback", params={"code": code, "state": state}, follow_redirects=False)
    assert cb.status_code == 302
    back = parse_qs(urlparse(cb.headers["location"]).query)
    assert back["state"] == ["claude-state"]
    return cid, verifier, back


def test_discovery_and_401_challenge():
    client, _ = build()
    r = client.post("/glpi/mcp", json={})
    assert r.status_code == 401
    assert f'resource_metadata="{BASE}/.well-known/oauth-protected-resource"' in r.headers["www-authenticate"]
    prm = client.get("/glpi/.well-known/oauth-protected-resource").json()
    assert prm["resource"] == f"{BASE}/mcp" and prm["authorization_servers"] == [BASE]
    for path in ("/.well-known/oauth-authorization-server/glpi",
                 "/.well-known/openid-configuration/glpi",
                 "/glpi/.well-known/openid-configuration"):
        meta = client.get(path).json()
        assert meta["issuer"] == BASE and meta["registration_endpoint"] == f"{BASE}/register"
        assert meta["code_challenge_methods_supported"] == ["S256"]


def test_member_gets_tokens_and_calls_mcp_then_refresh_rotates():
    client, fake = build()
    cid, verifier, back = sign_in(client, fake, groups=["other", GROUP.upper()])
    tok = client.post("/glpi/token", data={
        "grant_type": "authorization_code", "code": back["code"][0], "client_id": cid,
        "redirect_uri": CLAUDE_CB, "code_verifier": verifier}).json()
    assert tok["token_type"] == "Bearer" and tok["refresh_token"]
    r = client.post("/glpi/mcp", json={}, headers={"Authorization": f"Bearer {tok['access_token']}"})
    assert r.status_code == 200 and r.json()["user"] == "jvincent@mint.eco"
    # same path without the prefix (proxy that strips it)
    assert client.post("/mcp", json={}, headers={"Authorization": f"Bearer {tok['access_token']}"}).status_code == 200

    # code is single use
    again = client.post("/glpi/token", data={
        "grant_type": "authorization_code", "code": back["code"][0], "client_id": cid,
        "redirect_uri": CLAUDE_CB, "code_verifier": verifier})
    assert again.status_code == 400 and again.json()["error"] == "invalid_grant"

    new = client.post("/glpi/token", data={"grant_type": "refresh_token",
                                           "refresh_token": tok["refresh_token"], "client_id": cid}).json()
    assert new["refresh_token"] != tok["refresh_token"]
    # replay of the old refresh token after the grace period revokes the family
    import src.auth.entra_oauth as eo
    eo.REFRESH_REUSE_GRACE, saved = -1, eo.REFRESH_REUSE_GRACE
    try:
        replay = client.post("/glpi/token", data={"grant_type": "refresh_token",
                                                  "refresh_token": tok["refresh_token"], "client_id": cid})
        assert replay.json()["error"] == "invalid_grant"
        newer = client.post("/glpi/token", data={"grant_type": "refresh_token",
                                                 "refresh_token": new["refresh_token"], "client_id": cid})
        assert newer.json()["error"] == "invalid_grant"
    finally:
        eo.REFRESH_REUSE_GRACE = saved


def test_non_member_is_refused():
    client, fake = build()
    _, _, back = sign_in(client, fake, groups=["some-other-group"])
    assert back["error"] == ["access_denied"] and "code" not in back


def test_missing_groups_claim_without_graph_is_refused_and_with_graph_checked():
    client, fake = build()
    _, _, back = sign_in(client, fake)
    assert back["error"] == ["access_denied"]

    client, fake = build(entra_graph_check=True)
    _, _, back = sign_in(client, fake)
    assert "code" in back
    fake.graph_member = False
    _, _, back = sign_in(client, fake)
    assert back["error"] == ["access_denied"]


def test_graph_recheck_on_refresh_revokes_removed_member():
    client, fake = build(entra_graph_check=True)
    cid, verifier, back = sign_in(client, fake, groups=[GROUP])
    tok = client.post("/glpi/token", data={
        "grant_type": "authorization_code", "code": back["code"][0], "client_id": cid,
        "redirect_uri": CLAUDE_CB, "code_verifier": verifier}).json()
    fake.graph_enabled_user = False
    r = client.post("/glpi/token", data={"grant_type": "refresh_token",
                                         "refresh_token": tok["refresh_token"], "client_id": cid})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_wrong_tenant_and_bad_pkce_are_refused():
    client, fake = build()
    _, _, back = sign_in(client, fake, groups=[GROUP], tid="99999999-0000-0000-0000-000000000000")
    assert back["error"] == ["access_denied"]

    cid, verifier, back = sign_in(client, fake, groups=[GROUP])
    r = client.post("/glpi/token", data={
        "grant_type": "authorization_code", "code": back["code"][0], "client_id": cid,
        "redirect_uri": CLAUDE_CB, "code_verifier": "wrong" + verifier})
    assert r.json()["error"] == "invalid_grant"


def test_registration_only_accepts_claude_and_loopback_redirects():
    client, fake = build()
    assert client.post("/glpi/register", json={"redirect_uris": ["https://evil.example/cb"]}).status_code == 400
    # Claude Code: port-agnostic loopback
    reg = client.post("/glpi/register", json={"redirect_uris": ["http://localhost:3118/callback"]}).json()
    v, c = pkce()
    r = client.get("/glpi/authorize", params={
        "response_type": "code", "client_id": reg["client_id"], "redirect_uri": "http://localhost:4555/callback",
        "code_challenge": c, "code_challenge_method": "S256"}, follow_redirects=False)
    assert r.status_code == 302
    # unknown redirect for a known client: error page, no redirect
    r = client.get("/glpi/authorize", params={
        "response_type": "code", "client_id": reg["client_id"], "redirect_uri": CLAUDE_CB,
        "code_challenge": c, "code_challenge_method": "S256"}, follow_redirects=False)
    assert r.status_code == 400 and "location" not in r.headers


def test_forged_and_legacy_tokens():
    client, _ = build(legacy="L" * 40)
    forged = jwt.encode({"iss": BASE, "aud": f"{BASE}/mcp", "sub": "x", "iat": 0, "exp": 2**40},
                        "not-the-key" * 4, algorithm="HS256", headers={"typ": "at+jwt"})
    assert client.post("/glpi/mcp", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    r = client.post("/glpi/mcp", headers={"Authorization": "Bearer " + "L" * 40})
    assert r.status_code == 200 and r.json()["user"] == "legacy-shared-token"


def test_misconfigured_fails_closed():
    s = make_settings(entra_client_secret="", oauth_signing_key="short")
    assert oauth_routes.init_oauth(s) is None
    app = FastAPI()

    @app.post("/mcp")
    async def mcp(request: Request):
        refused = oauth_routes.check_mcp_request(request, None)
        return refused or {"ok": True}

    r = TestClient(app).post("/mcp", headers={"Authorization": "Bearer x"})
    assert r.status_code == 503
