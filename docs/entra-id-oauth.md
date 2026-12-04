# Sign-in with Microsoft Entra ID

With `OAUTH_ENABLED=true`, each person connects the GLPI connector in Claude
with their own Microsoft account, and only members of the Entra groups listed
in `ENTRA_ALLOWED_GROUP_IDS` get through.

Claude cannot use Entra ID directly as the authorization server: Entra ID has
no Dynamic Client Registration and accepts the MCP URL as a resource only when
it is an Application ID URI on a domain the tenant has verified. So this server
is the authorization server Claude talks to, and it sends the person to Entra
ID to sign in.

## Endpoints (under OAUTH_PUBLIC_BASE_URL)

| Path | Called by |
| - | - |
| `/.well-known/oauth-protected-resource` | Claude (Anthropic IPs) |
| `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration` (also at the root with the base path appended) | Claude |
| `/register`, `/token` | Claude |
| `/authorize`, `/oauth/callback` | **the person's browser** |
| `/mcp` | Claude, with the access token |

`/authorize` and `/oauth/callback` are opened by the person's browser, so an
IP allowlist in front of the server must let them through from anywhere.

## Entra ID app registration

1. App registrations > New registration, single tenant, redirect URI (Web):
   `<OAUTH_PUBLIC_BASE_URL>/oauth/callback`.
2. Certificates & secrets > new client secret → `ENTRA_CLIENT_SECRET`.
3. Token configuration > Add groups claim > *Groups assigned to the
   application*, ID token: Group ID.
4. Enterprise applications > the app > Properties: *Assignment required* = Yes;
   Users and groups: add the allowed group(s).
5. Optional, `ENTRA_GRAPH_CHECK=true`: API permissions > Microsoft Graph >
   Application permissions `User.Read.All` and `GroupMember.Read.All`, then
   grant admin consent. Membership and account status are then checked again
   at every token refresh (every hour by default).

## Revoking access

- Remove the person from the group: no new sign-in; with
  `ENTRA_GRAPH_CHECK=true` the current session ends at the next refresh (within
  `OAUTH_ACCESS_TOKEN_TTL`), otherwise when the refresh token expires.
- Everyone at once: change `OAUTH_SIGNING_KEY` and delete `OAUTH_DB_PATH`.
