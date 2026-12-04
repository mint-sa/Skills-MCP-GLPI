"""
HTTP side of the Entra ID sign-in: OAuth endpoints, discovery documents, the
/mcp guard and the path-prefix handling for a reverse proxy that serves this
server under a sub-path such as /glpi.
"""

from __future__ import annotations

import base64
import html
import time
from urllib.parse import parse_qsl, unquote, urlencode, urlparse

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from src.auth.entra_oauth import (
    AuthorizationServer,
    EntraClient,
    OAuthConfig,
    OAuthError,
    OAuthStore,
)
from src.logger import logger

router = APIRouter(tags=["OAuth"])

_server: AuthorizationServer | None = None
_problems: list[str] = []
_last_purge = 0.0


def init_oauth(settings, store: OAuthStore | None = None,
               entra: EntraClient | None = None) -> AuthorizationServer | None:
    """Builds the authorization server from settings. With missing settings the
    server stays None and /mcp fails closed (503)."""
    global _server, _problems
    cfg = OAuthConfig.from_settings(settings)
    _problems = cfg.problems()
    if _problems:
        _server = None
        logger.error("OAuth enabled but misconfigured, /mcp is closed: " + "; ".join(_problems))
        return None
    _server = AuthorizationServer(cfg, store or OAuthStore(cfg.db_path), entra or EntraClient(cfg))
    logger.info(f"OAuth sign-in through Entra ID enabled for {cfg.resource} "
                f"(groups: {', '.join(cfg.allowed_group_ids)})")
    return _server


def get_server() -> AuthorizationServer | None:
    return _server


def _purge() -> None:
    global _last_purge
    if _server and time.time() - _last_purge > 300:
        _last_purge = time.time()
        _server.store.purge()


def _need_server() -> AuthorizationServer:
    if _server is None:
        raise OAuthError("temporarily_unavailable", "OAuth is not configured on this server", 503)
    _purge()
    return _server


def _error_json(exc: OAuthError) -> JSONResponse:
    return JSONResponse(status_code=exc.status,
                        content={"error": exc.error, "error_description": exc.description},
                        headers={"Cache-Control": "no-store"})


def _error_page(title: str, detail: str, status: int = 400) -> HTMLResponse:
    body = f"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>GLPI MCP</title>
<style>body{{font-family:system-ui,sans-serif;max-width:560px;margin:15vh auto;padding:0 16px;color:#222}}
h1{{font-size:1.3rem}}p{{color:#555;line-height:1.5}}</style></head>
<body><h1>{html.escape(title)}</h1><p>{html.escape(detail)}</p></body></html>"""
    return HTMLResponse(body, status_code=status)


def _redirect_with(uri: str, params: dict) -> RedirectResponse:
    params = {k: v for k, v in params.items() if v is not None}
    sep = "&" if urlparse(uri).query else "?"
    return RedirectResponse(uri + sep + urlencode(params), status_code=302)


# ─────────────────────────── discovery ───────────────────────────
# The suffix variants answer the RFC 8414 / RFC 9728 "path insertion" forms
# (/.well-known/oauth-authorization-server/glpi) when the proxy routes them here.

@router.get("/.well-known/oauth-protected-resource")
@router.get("/.well-known/oauth-protected-resource/{suffix:path}")
async def protected_resource_metadata(suffix: str = ""):
    try:
        return JSONResponse(_need_server().protected_resource_metadata())
    except OAuthError as exc:
        return _error_json(exc)


@router.get("/.well-known/oauth-authorization-server")
@router.get("/.well-known/oauth-authorization-server/{suffix:path}")
@router.get("/.well-known/openid-configuration")
@router.get("/.well-known/openid-configuration/{suffix:path}")
async def authorization_server_metadata(suffix: str = ""):
    try:
        return JSONResponse(_need_server().authorization_server_metadata())
    except OAuthError as exc:
        return _error_json(exc)


# ─────────────────────────── endpoints ───────────────────────────

@router.post("/register")
async def register(request: Request):
    try:
        server = _need_server()
        try:
            body = await request.json()
        except Exception:
            raise OAuthError("invalid_client_metadata", "Body must be JSON")
        if not isinstance(body, dict):
            raise OAuthError("invalid_client_metadata", "Body must be a JSON object")
        out = server.register(body)
        logger.info(f"OAuth client registered: {out['client_id']} "
                    f"({out.get('client_name', '')}) -> {', '.join(out['redirect_uris'])}")
        return JSONResponse(out, status_code=201, headers={"Cache-Control": "no-store"})
    except OAuthError as exc:
        logger.warning(f"OAuth registration refused: {exc.description}")
        return _error_json(exc)


@router.get("/authorize")
async def authorize(request: Request):
    params = dict(request.query_params)
    try:
        server = _need_server()
        server.client_for_redirect(params.get("client_id", ""), params.get("redirect_uri", ""))
    except OAuthError as exc:
        logger.warning(f"OAuth authorize refused: {exc.description}")
        return _error_page("Connexion impossible", exc.description, exc.status)
    try:
        return RedirectResponse(server.start(params), status_code=302)
    except OAuthError as exc:
        return _redirect_with(params["redirect_uri"], {
            "error": exc.error, "error_description": exc.description,
            "state": params.get("state")})


@router.get("/oauth/callback")
async def oauth_callback(request: Request):
    q = request.query_params
    try:
        server = _need_server()
    except OAuthError as exc:
        return _error_page("Service indisponible", exc.description, 503)
    tx = server.pending(q.get("state", ""))
    if tx is None:
        return _error_page("Connexion expirée",
                           "Cette tentative de connexion a expiré ou a déjà servi. "
                           "Relancez la connexion depuis Claude.")
    back = {"state": tx.get("state")}
    if q.get("error"):
        logger.warning(f"Entra ID sign-in failed: {q.get('error')} {q.get('error_description', '')[:300]}")
        return _redirect_with(tx["redirect_uri"], {
            **back, "error": "access_denied",
            "error_description": "Sign-in with Microsoft Entra ID failed"})
    try:
        code, user = await server.finish(tx, q.get("code", ""))
    except OAuthError as exc:
        logger.warning(f"OAuth sign-in refused: {exc.description}")
        return _redirect_with(tx["redirect_uri"], {
            **back, "error": exc.error, "error_description": exc.description})
    except Exception as exc:  # network error towards Entra ID, etc.
        logger.error(f"OAuth callback error: {type(exc).__name__}: {exc}")
        return _redirect_with(tx["redirect_uri"], {
            **back, "error": "server_error",
            "error_description": "Sign-in could not be completed"})
    logger.info(f"OAuth sign-in granted to {user.upn} ({user.oid})")
    return _redirect_with(tx["redirect_uri"], {**back, "code": code})


def _client_credentials(request: Request, form: dict) -> tuple[str, str | None]:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            raw = base64.b64decode(auth[6:].strip()).decode()
            cid, _, secret = raw.partition(":")
            return unquote(cid), unquote(secret)
        except Exception:
            raise OAuthError("invalid_client", "Malformed Basic authorization", 401)
    return form.get("client_id", ""), form.get("client_secret")


@router.post("/token")
async def token(request: Request):
    try:
        server = _need_server()
        # application/x-www-form-urlencoded (RFC 6749), parsed without python-multipart
        form = dict(parse_qsl((await request.body()).decode("utf-8", "replace"),
                              keep_blank_values=True))
        client_id, secret = _client_credentials(request, form)
        out = await server.token(form, client_id, secret)
        return JSONResponse(out, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
    except OAuthError as exc:
        if exc.error != "invalid_grant" or "expired" not in exc.description:
            logger.warning(f"OAuth token refused: {exc.error}: {exc.description}")
        return _error_json(exc)


# ─────────────────────────── /mcp guard ───────────────────────────

def unauthorized(error: str | None, description: str) -> JSONResponse:
    server = _server
    challenge = "Bearer"
    if server:
        challenge += f' resource_metadata="{server.cfg.resource_metadata_url}", scope="mcp"'
    if error:
        challenge += f', error="{error}", error_description="{description}"'
    return JSONResponse(status_code=401,
                        content={"error": error or "unauthorized", "error_description": description},
                        headers={"WWW-Authenticate": challenge})


def check_mcp_request(request: Request, legacy_token: str | None) -> JSONResponse | None:
    """None when the call may go on (request.state.mcp_user is then set),
    otherwise the response to return."""
    if _server is None:
        return JSONResponse(status_code=503, content={
            "error": "temporarily_unavailable",
            "error_description": "OAuth is enabled but not configured: " + "; ".join(_problems)})
    authorization = request.headers.get("authorization", "")
    if not authorization.lower().startswith("bearer "):
        return unauthorized(None, "Sign-in required")
    token = authorization[7:].strip()
    claims = _server.verify_access_token(token)
    if claims:
        request.state.mcp_user = claims.get("upn") or claims.get("sub")
        return None
    if legacy_token and len(token) == len(legacy_token):
        import hmac
        if hmac.compare_digest(token, legacy_token):
            request.state.mcp_user = "legacy-shared-token"
            return None
    return unauthorized("invalid_token", "Invalid or expired access token")


# ─────────────────────────── path prefix ───────────────────────────

class StripPrefixMiddleware:
    """Serves the app both at / and under the path of OAUTH_PUBLIC_BASE_URL
    (e.g. /glpi), whether or not the reverse proxy strips that prefix."""

    def __init__(self, app, prefix: str):
        self.app = app
        self.prefix = "/" + prefix.strip("/") if prefix and prefix.strip("/") else ""

    async def __call__(self, scope, receive, send):
        if self.prefix and scope["type"] in ("http", "websocket"):
            path = scope.get("path", "")
            if path == self.prefix or path.startswith(self.prefix + "/"):
                scope = dict(scope)
                scope["path"] = path[len(self.prefix):] or "/"
                raw = scope.get("raw_path")
                if raw:
                    scope["raw_path"] = raw[len(self.prefix):] or b"/"
        await self.app(scope, receive, send)
