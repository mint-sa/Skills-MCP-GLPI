"""
OAuth 2.1 authorization server for the MCP endpoint, with sign-in delegated
to Microsoft Entra ID and access restricted to Entra groups.

Why a server of its own instead of pointing Claude at Entra ID directly:
Entra ID has no Dynamic Client Registration, and it only accepts the MCP URL as
a resource when that URL is an Application ID URI on a domain the tenant has
verified. A tunnel hostname can never be one. So Claude registers and signs in
here; this server sends the person to Entra ID, checks the group membership in
the ID token, then issues its own short-lived access token for /mcp.

Flow:
  Claude --/register--> client stored (redirect URIs from an allowlist only)
  Claude --/authorize--> pending sign-in stored --> 302 to Entra ID
  Entra  --/oauth/callback--> ID token checked (signature, issuer, audience,
         nonce, tenant, group) --> one-time code --> 302 to Claude
  Claude --/token--> PKCE checked --> access token (JWT HS256) + refresh token
  Claude --/mcp with Bearer--> access token checked on each call

Persistent state (registered clients, refresh tokens) lives in SQLite so that a
redeploy does not sign everyone out. Refresh tokens are stored as SHA-256
hashes, rotate on every use, and a replayed one revokes its whole family.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx
import jwt

ACCESS_TOKEN_TYPE = "at+jwt"
PENDING_TTL = 600          # time to finish the Entra ID sign-in
CODE_TTL = 120             # authorization code lifetime
REFRESH_REUSE_GRACE = 30   # seconds a just-rotated refresh token may be retried
JWKS_CACHE_TTL = 3600


class OAuthError(Exception):
    """An OAuth error to return as {"error": code, "error_description": ...}."""

    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce_s256(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode()).digest())


def split_csv(value: str) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


# ─────────────────────────── configuration ───────────────────────────


@dataclass
class OAuthConfig:
    public_base_url: str
    signing_key: str
    tenant_id: str
    client_id: str
    client_secret: str
    allowed_group_ids: list[str]
    db_path: str
    authority: str = "https://login.microsoftonline.com"
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 14 * 86400
    allowed_redirect_uris: list[str] = field(default_factory=list)
    allow_loopback_redirect: bool = True
    graph_check: bool = False

    @classmethod
    def from_settings(cls, s: Any) -> "OAuthConfig":
        return cls(
            public_base_url=(s.oauth_public_base_url or "").rstrip("/"),
            signing_key=s.oauth_signing_key or "",
            tenant_id=s.entra_tenant_id or "",
            client_id=s.entra_client_id or "",
            client_secret=s.entra_client_secret or "",
            allowed_group_ids=[g.lower() for g in split_csv(s.entra_allowed_group_ids)],
            db_path=s.oauth_db_path,
            authority=(s.entra_authority or "https://login.microsoftonline.com").rstrip("/"),
            access_token_ttl=int(s.oauth_access_token_ttl),
            refresh_token_ttl=int(s.oauth_refresh_token_ttl),
            allowed_redirect_uris=split_csv(s.oauth_allowed_redirect_uris),
            allow_loopback_redirect=bool(s.oauth_allow_loopback_redirect),
            graph_check=bool(s.entra_graph_check),
        )

    def problems(self) -> list[str]:
        """What is missing or unsafe; an empty list means ready to serve."""
        out = []
        if not self.public_base_url.startswith("https://"):
            out.append("OAUTH_PUBLIC_BASE_URL must be the public https URL (without /mcp)")
        if len(self.signing_key) < 32:
            out.append("OAUTH_SIGNING_KEY must be at least 32 characters")
        for name, value in (("ENTRA_TENANT_ID", self.tenant_id),
                            ("ENTRA_CLIENT_ID", self.client_id),
                            ("ENTRA_CLIENT_SECRET", self.client_secret)):
            if not value:
                out.append(f"{name} is empty")
        if not self.allowed_group_ids:
            out.append("ENTRA_ALLOWED_GROUP_IDS is empty")
        return out

    @property
    def issuer(self) -> str:
        return self.public_base_url

    @property
    def resource(self) -> str:
        return f"{self.public_base_url}/mcp"

    @property
    def callback_url(self) -> str:
        return f"{self.public_base_url}/oauth/callback"

    @property
    def resource_metadata_url(self) -> str:
        return f"{self.public_base_url}/.well-known/oauth-protected-resource"

    @property
    def entra_base(self) -> str:
        return f"{self.authority}/{self.tenant_id}"

    @property
    def entra_issuer(self) -> str:
        return f"{self.entra_base}/v2.0"


# ─────────────────────────── storage ───────────────────────────


class OAuthStore:
    """SQLite storage. One uvicorn worker, so a lock around one connection."""

    def __init__(self, path: str):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._lock = threading.Lock()
        with self._lock:
            self._db.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY, data TEXT NOT NULL, created INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS pending (
                    id TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS codes (
                    id TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    id TEXT PRIMARY KEY, family TEXT NOT NULL, data TEXT NOT NULL,
                    expires INTEGER NOT NULL, used_at INTEGER);
                CREATE INDEX IF NOT EXISTS refresh_family ON refresh_tokens(family);
                """
            )

    def _exec(self, sql: str, args: tuple = ()) -> list[tuple]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def purge(self) -> None:
        now = int(time.time())
        for table in ("pending", "codes", "refresh_tokens"):
            self._exec(f"DELETE FROM {table} WHERE expires < ?", (now,))

    # clients
    def add_client(self, client_id: str, data: dict) -> None:
        self._exec("INSERT INTO clients VALUES (?, ?, ?)",
                   (client_id, json.dumps(data), int(time.time())))

    def get_client(self, client_id: str) -> dict | None:
        rows = self._exec("SELECT data FROM clients WHERE client_id = ?", (client_id,))
        return json.loads(rows[0][0]) if rows else None

    # one-shot items (pending sign-ins, authorization codes)
    def put(self, table: str, key: str, data: dict, ttl: int) -> None:
        self._exec(f"INSERT INTO {table} VALUES (?, ?, ?)",
                   (key, json.dumps(data), int(time.time()) + ttl))

    def take(self, table: str, key: str) -> dict | None:
        """Read and delete in one step, so a value can be used once only."""
        with self._lock:
            rows = self._db.execute(f"SELECT data, expires FROM {table} WHERE id = ?",
                                    (key,)).fetchall()
            self._db.execute(f"DELETE FROM {table} WHERE id = ?", (key,))
        if not rows or rows[0][1] < time.time():
            return None
        return json.loads(rows[0][0])

    # refresh tokens
    def add_refresh(self, token_hash: str, family: str, data: dict, ttl: int) -> None:
        self._exec("INSERT INTO refresh_tokens VALUES (?, ?, ?, ?, NULL)",
                   (token_hash, family, json.dumps(data), int(time.time()) + ttl))

    def use_refresh(self, token_hash: str) -> tuple[str, dict | None, str | None]:
        """Mark a refresh token used. Returns (status, data, family) where status
        is "ok", "unknown", "expired", "retry" (reused within the grace period)
        or "replayed" (reused later: the family is revoked)."""
        now = int(time.time())
        with self._lock:
            rows = self._db.execute(
                "SELECT family, data, expires, used_at FROM refresh_tokens WHERE id = ?",
                (token_hash,)).fetchall()
            if not rows:
                return "unknown", None, None
            family, data, expires, used_at = rows[0]
            if expires < now:
                return "expired", None, family
            if used_at is not None:
                if now - used_at <= REFRESH_REUSE_GRACE:
                    return "retry", None, family
                self._db.execute("DELETE FROM refresh_tokens WHERE family = ?", (family,))
                return "replayed", None, family
            self._db.execute("UPDATE refresh_tokens SET used_at = ? WHERE id = ?",
                             (now, token_hash))
            return "ok", json.loads(data), family

    def revoke_family(self, family: str) -> None:
        self._exec("DELETE FROM refresh_tokens WHERE family = ?", (family,))


# ─────────────────────────── Entra ID ───────────────────────────


class EntraClient:
    """Talks to Entra ID: code exchange, ID token checks, Graph membership."""

    def __init__(self, cfg: OAuthConfig, http: httpx.AsyncClient | None = None):
        self.cfg = cfg
        self._http = http
        self._jwks: dict[str, Any] = {}
        self._jwks_at = 0.0
        self._graph_token: tuple[str, float] | None = None

    def http(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=8.0)
        return self._http

    def authorize_url(self, state: str, nonce: str, verifier: str) -> str:
        params = {
            "client_id": self.cfg.client_id,
            "response_type": "code",
            "response_mode": "query",
            "redirect_uri": self.cfg.callback_url,
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": pkce_s256(verifier),
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        return f"{self.cfg.entra_base}/oauth2/v2.0/authorize?" + str(httpx.QueryParams(params))

    async def exchange_code(self, code: str, verifier: str) -> dict:
        resp = await self.http().post(
            f"{self.cfg.entra_base}/oauth2/v2.0/token",
            data={
                "client_id": self.cfg.client_id,
                "client_secret": self.cfg.client_secret,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.cfg.callback_url,
                "code_verifier": verifier,
                "scope": "openid profile email",
            },
        )
        body = resp.json() if resp.content else {}
        if resp.status_code != 200 or "id_token" not in body:
            raise OAuthError("access_denied",
                             f"Entra ID refused the code: {body.get('error_description') or body.get('error') or resp.status_code}")
        return body

    async def _signing_key(self, kid: str):
        fresh = time.time() - self._jwks_at < JWKS_CACHE_TTL
        if kid not in self._jwks or not fresh:
            resp = await self.http().get(f"{self.cfg.entra_base}/discovery/v2.0/keys")
            resp.raise_for_status()
            self._jwks = {k["kid"]: jwt.PyJWK(k, algorithm="RS256").key
                          for k in resp.json().get("keys", []) if k.get("kid")}
            self._jwks_at = time.time()
        if kid not in self._jwks:
            raise OAuthError("access_denied", "Unknown Entra ID signing key")
        return self._jwks[kid]

    async def validate_id_token(self, id_token: str, nonce: str) -> dict:
        try:
            header = jwt.get_unverified_header(id_token)
            key = await self._signing_key(header.get("kid", ""))
            claims = jwt.decode(
                id_token, key, algorithms=["RS256"], audience=self.cfg.client_id,
                issuer=self.cfg.entra_issuer, leeway=120,
                options={"require": ["exp", "iat", "aud", "iss", "sub"]},
            )
        except OAuthError:
            raise
        except jwt.PyJWTError as exc:
            raise OAuthError("access_denied", f"Invalid Entra ID token: {exc}")
        if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OAuthError("access_denied", "Entra ID token nonce mismatch")
        if str(claims.get("tid", "")).lower() != self.cfg.tenant_id.lower():
            raise OAuthError("access_denied", "Account from another tenant")
        if not claims.get("oid"):
            raise OAuthError("access_denied", "Entra ID token has no object id")
        return claims

    async def _graph_app_token(self) -> str:
        if self._graph_token and self._graph_token[1] > time.time() + 60:
            return self._graph_token[0]
        resp = await self.http().post(
            f"{self.cfg.entra_base}/oauth2/v2.0/token",
            data={"client_id": self.cfg.client_id, "client_secret": self.cfg.client_secret,
                  "grant_type": "client_credentials",
                  "scope": "https://graph.microsoft.com/.default"},
        )
        resp.raise_for_status()
        body = resp.json()
        self._graph_token = (body["access_token"], time.time() + int(body.get("expires_in", 3600)))
        return self._graph_token[0]

    async def graph_is_member(self, oid: str) -> bool:
        """True if the user exists, is enabled and is in an allowed group."""
        token = await self._graph_app_token()
        headers = {"Authorization": f"Bearer {token}"}
        user = await self.http().get(
            f"https://graph.microsoft.com/v1.0/users/{oid}?$select=accountEnabled",
            headers=headers)
        if user.status_code == 404:
            return False
        user.raise_for_status()
        if not user.json().get("accountEnabled", False):
            return False
        resp = await self.http().post(
            f"https://graph.microsoft.com/v1.0/users/{oid}/checkMemberGroups",
            headers=headers, json={"groupIds": self.cfg.allowed_group_ids})
        resp.raise_for_status()
        found = {g.lower() for g in resp.json().get("value", [])}
        return bool(found & set(self.cfg.allowed_group_ids))

    async def is_allowed(self, claims: dict) -> bool:
        groups = claims.get("groups")
        if isinstance(groups, list):
            return bool({str(g).lower() for g in groups} & set(self.cfg.allowed_group_ids))
        # No groups claim: more than 200 groups (overage) or claim not configured.
        if self.cfg.graph_check:
            return await self.graph_is_member(claims["oid"])
        raise OAuthError(
            "access_denied",
            "The Entra ID token carries no groups claim: configure the app "
            "registration to emit groups, or enable ENTRA_GRAPH_CHECK")


# ─────────────────────────── authorization server ───────────────────────────


@dataclass
class User:
    oid: str
    upn: str
    name: str


class AuthorizationServer:
    def __init__(self, cfg: OAuthConfig, store: OAuthStore, entra: EntraClient):
        self.cfg = cfg
        self.store = store
        self.entra = entra

    # metadata
    def protected_resource_metadata(self) -> dict:
        return {
            "resource": self.cfg.resource,
            "authorization_servers": [self.cfg.issuer],
            "scopes_supported": ["mcp"],
            "bearer_methods_supported": ["header"],
            "resource_name": "GLPI (Mint)",
        }

    def authorization_server_metadata(self) -> dict:
        base = self.cfg.public_base_url
        return {
            "issuer": self.cfg.issuer,
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/token",
            "registration_endpoint": f"{base}/register",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "scopes_supported": ["mcp"],
        }

    # redirect URIs
    def redirect_allowed(self, uri: str) -> bool:
        if uri in self.cfg.allowed_redirect_uris:
            return True
        if self.cfg.allow_loopback_redirect:
            p = urlparse(uri)
            return (p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1")
                    and not p.query and not p.fragment)
        return False

    @staticmethod
    def _same_redirect(registered: str, given: str) -> bool:
        if registered == given:
            return True
        a, b = urlparse(registered), urlparse(given)
        # RFC 8252: loopback redirects match whatever the port
        return (a.scheme == b.scheme == "http" and a.hostname == b.hostname
                and a.hostname in ("localhost", "127.0.0.1") and a.path == b.path)

    # dynamic client registration (RFC 7591)
    def register(self, body: dict) -> dict:
        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not uris or not all(isinstance(u, str) for u in uris):
            raise OAuthError("invalid_redirect_uri", "redirect_uris is required")
        refused = [u for u in uris if not self.redirect_allowed(u)]
        if refused:
            raise OAuthError("invalid_redirect_uri", f"Redirect URI not allowed: {refused[0]}")
        method = body.get("token_endpoint_auth_method") or "none"
        if method not in ("none", "client_secret_post", "client_secret_basic"):
            raise OAuthError("invalid_client_metadata", f"Unsupported auth method {method}")
        client_id = uuid.uuid4().hex
        data = {
            "redirect_uris": uris,
            "token_endpoint_auth_method": method,
            "client_name": str(body.get("client_name") or "")[:200],
        }
        out = {
            "client_id": client_id,
            "client_id_issued_at": int(time.time()),
            "redirect_uris": uris,
            "token_endpoint_auth_method": method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        }
        if data["client_name"]:
            out["client_name"] = data["client_name"]
        if method != "none":
            secret = secrets.token_urlsafe(32)
            data["secret_hash"] = _sha256(secret)
            out["client_secret"] = secret
            out["client_secret_expires_at"] = 0
        self.store.add_client(client_id, data)
        return out

    def client_for_redirect(self, client_id: str, redirect_uri: str) -> dict:
        """The client, if redirect_uri is one of its own. Errors here must be
        shown to the person, never redirected (RFC 6749 §4.1.2.1)."""
        client = self.store.get_client(client_id or "")
        if not client:
            raise OAuthError("invalid_client", "Unknown client_id")
        if not any(self._same_redirect(r, redirect_uri) for r in client["redirect_uris"]):
            raise OAuthError("invalid_request", "redirect_uri does not match the client")
        return client

    # /authorize
    def start(self, params: dict) -> str:
        """Validates the request from Claude and returns the Entra ID URL."""
        if params.get("response_type") != "code":
            raise OAuthError("unsupported_response_type", "response_type must be code")
        if params.get("code_challenge_method") != "S256" or not params.get("code_challenge"):
            raise OAuthError("invalid_request", "PKCE with S256 is required")
        resource = params.get("resource")
        if resource and resource.rstrip("/") not in (self.cfg.resource, self.cfg.public_base_url):
            raise OAuthError("invalid_target", "Unknown resource")
        tx_id = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        self.store.put("pending", _sha256(tx_id), {
            "client_id": params["client_id"],
            "redirect_uri": params["redirect_uri"],
            "state": params.get("state"),
            "code_challenge": params["code_challenge"],
            "scope": params.get("scope") or "mcp",
            "nonce": nonce,
            "verifier": verifier,
        }, PENDING_TTL)
        return self.entra.authorize_url(tx_id, nonce, verifier)

    def pending(self, tx_id: str) -> dict | None:
        return self.store.take("pending", _sha256(tx_id or ""))

    # /oauth/callback
    async def finish(self, tx: dict, entra_code: str) -> tuple[str, User]:
        tokens = await self.entra.exchange_code(entra_code, tx["verifier"])
        claims = await self.entra.validate_id_token(tokens["id_token"], tx["nonce"])
        user = User(oid=claims["oid"],
                    upn=claims.get("preferred_username") or claims.get("upn") or claims.get("email") or claims["oid"],
                    name=claims.get("name") or "")
        if not await self.entra.is_allowed(claims):
            raise OAuthError("access_denied",
                             f"{user.upn} is not a member of an allowed Entra ID group")
        code = secrets.token_urlsafe(32)
        self.store.put("codes", _sha256(code), {
            "client_id": tx["client_id"], "redirect_uri": tx["redirect_uri"],
            "code_challenge": tx["code_challenge"], "scope": tx["scope"],
            "user": user.__dict__,
        }, CODE_TTL)
        return code, user

    # /token
    def authenticate_client(self, client_id: str, secret: str | None) -> dict:
        client = self.store.get_client(client_id or "")
        if not client:
            raise OAuthError("invalid_client", "Unknown client", 401)
        if client.get("token_endpoint_auth_method", "none") != "none":
            if not secret or not hmac.compare_digest(_sha256(secret), client.get("secret_hash", "")):
                raise OAuthError("invalid_client", "Client authentication failed", 401)
        return client

    async def token(self, form: dict, client_id: str, secret: str | None) -> dict:
        self.authenticate_client(client_id, secret)
        grant = form.get("grant_type")
        if grant == "authorization_code":
            item = self.store.take("codes", _sha256(form.get("code") or ""))
            if not item or item["client_id"] != client_id:
                raise OAuthError("invalid_grant", "Invalid or expired authorization code")
            if not self._same_redirect(item["redirect_uri"], form.get("redirect_uri") or ""):
                raise OAuthError("invalid_grant", "redirect_uri mismatch")
            verifier = form.get("code_verifier") or ""
            if not verifier or not hmac.compare_digest(pkce_s256(verifier), item["code_challenge"]):
                raise OAuthError("invalid_grant", "PKCE verification failed")
            return self._issue(client_id, item["user"], item["scope"], uuid.uuid4().hex)
        if grant == "refresh_token":
            status, data, family = self.store.use_refresh(_sha256(form.get("refresh_token") or ""))
            if status != "ok" or data is None:
                raise OAuthError("invalid_grant", f"Refresh token {status}")
            if data["client_id"] != client_id:
                self.store.revoke_family(family)
                raise OAuthError("invalid_grant", "Refresh token issued to another client")
            if self.cfg.graph_check:
                try:
                    allowed = await self.entra.graph_is_member(data["user"]["oid"])
                except httpx.HTTPError as exc:
                    raise OAuthError("temporarily_unavailable", f"Microsoft Graph: {exc}", 503)
                if not allowed:
                    self.store.revoke_family(family)
                    raise OAuthError("invalid_grant", "No longer a member of an allowed group")
            return self._issue(client_id, data["user"], data["scope"], family)
        raise OAuthError("unsupported_grant_type", f"Unsupported grant_type {grant}")

    def _issue(self, client_id: str, user: dict, scope: str, family: str) -> dict:
        now = int(time.time())
        access = jwt.encode({
            "iss": self.cfg.issuer, "aud": self.cfg.resource, "sub": user["oid"],
            "upn": user["upn"], "name": user.get("name", ""), "client_id": client_id,
            "scope": scope, "iat": now, "exp": now + self.cfg.access_token_ttl,
            "jti": uuid.uuid4().hex,
        }, self.cfg.signing_key, algorithm="HS256", headers={"typ": ACCESS_TOKEN_TYPE})
        refresh = secrets.token_urlsafe(48)
        self.store.add_refresh(_sha256(refresh), family,
                               {"client_id": client_id, "user": user, "scope": scope},
                               self.cfg.refresh_token_ttl)
        return {"access_token": access, "token_type": "Bearer",
                "expires_in": self.cfg.access_token_ttl, "refresh_token": refresh,
                "scope": scope}

    # /mcp
    def verify_access_token(self, token: str) -> dict | None:
        try:
            if jwt.get_unverified_header(token).get("typ") != ACCESS_TOKEN_TYPE:
                return None
            return jwt.decode(token, self.cfg.signing_key, algorithms=["HS256"],
                              audience=self.cfg.resource, issuer=self.cfg.issuer,
                              options={"require": ["exp", "iat", "sub", "aud", "iss"]})
        except jwt.PyJWTError:
            return None
