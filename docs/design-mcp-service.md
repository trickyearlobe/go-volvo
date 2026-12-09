# Design: go-volvo as a token-owning service with an MCP interface

Status: idea / not started (2026-12-09)

## Why

- Let Claude (Claude Code locally, and Claude.ai connectors from anywhere) read the
  car directly — battery, range, charging, location, doors/windows, warnings —
  independent of Home Assistant's Volvo integration (which has been needing
  frequent re-auth via its Nabu Casa account-linking path).
- Expose Connected Vehicle API data HA doesn't surface, via our own published app's scopes.
- Stop the CLI and any other client from racing each other on Volvo's rotating,
  single-use refresh tokens.

## Goals / non-goals

- **Goal:** one process (or one storage record) is the *only* owner of the Volvo
  tokens; CLI and MCP are clients of it.
- **Goal:** MCP server usable from both Claude Code and Claude.ai.
- **Goal:** read-only tools first.
- **Non-goal (for now):** remote commands (lock/unlock, climate, honk/flash).
  If added later, they sit behind an explicit `confirm: true` argument and a
  separate scope, and unlock stays off the internet-facing deployment.

## Architecture

Same binary, new modes:

```
go-volvo serve        # long-running service (home) OR Lambda handler (cloud)
go-volvo <cmd>        # CLI: an OAuth client of the service (no Volvo credentials on the client)
go-volvo mcp          # optional stdio shim that proxies to the service's MCP endpoint
```

### Token ownership

- The service is the only thing that refreshes or persists tokens.
- Refresh *proactively* before expiry (access tokens are short-lived), so requests
  never wait on a refresh.
- **Home service:** Volvo tokens stay in `~/.go-volvo.yaml` on the service host
  (existing save logic). Clients still authenticate with OAuth (below), even locally.
- **Lambda:** no persistent process or disk, so tokens live in DynamoDB (or
  Secrets Manager). Refresh uses a **conditional write** ("only save if the stored
  refresh token is still the one I read") — that is the lock that makes the
  single-owner guarantee hold across concurrent invocations. An EventBridge
  schedule (e.g. every 20 min) refreshes ahead of expiry; requests also refresh
  lazily if they find an expired token.
- The mTLS client cert/key (`tlscert`/`tlskey`) and VCC API key move to Secrets
  Manager in the Lambda deployment.
- Warn before the developer-app grant lapses (custom app credentials have a
  limited grant period): e.g. push a notification via Home Assistant.

### MCP transport

- Streamable HTTP MCP endpoint hosted by the service itself (Lambda Function URL
  or API Gateway in the cloud; localhost in the home deployment).
- Claude Code: add as an HTTP MCP server. Claude.ai: add as a custom connector.

### Authentication: OAuth for every client

**Decision (owner, 2026-12-09): one auth scheme for all clients — OAuth.** MCP
(Claude.ai, Claude Code), the CLI and anything else are OAuth clients of the
service; no API keys or bespoke schemes. Options considered before deciding:

| Option | Works from | Notes |
|---|---|---|
| API key in header | Claude Code | Simplest; not sendable by Claude.ai connectors (verify current connector UI). |
| API key in URL path | Both | Works, but URLs land in logs — treat as a password, rotate. |
| Challenge-response | Neither | Clients only replay a static credential; can't compute responses. |
| OAuth via Cognito | Both | AWS hosts login/tokens; partial support for the discovery/registration Claude.ai expects — likely manual client ID/secret entry. |
| OAuth, minimal built-in AS | Both | Discovery metadata + `/authorize` (single-user password/passkey) + `/token`, optionally dynamic client registration. A few hundred lines of Go. |
| **OAuth delegated to Volvo ID** | Both | **Chosen.** See below. |

**Chosen: delegate the MCP OAuth login to Volvo ID.**

1. Claude.ai/Claude Code starts the MCP OAuth flow against our service
   (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`,
   `/authorize`, `/token`, optionally `/register`).
2. Our `/authorize` redirects the browser to **Volvo ID** login using our published
   app's client ID.
3. On Volvo's callback we store the Volvo tokens (needed anyway) and check the
   identity is ours (allow-list the Volvo user and/or VIN `YV12ZEK82RS070920`).
4. We issue *our own* short-lived MCP access token + refresh token to the client.
   Claude never sees Volvo tokens.

Benefits: no separate password store; logging in to the connector also renews
the Volvo grant; only the car owner can authorise.

**CLI as an OAuth client:** `go-volvo login` runs authorization code + PKCE
against the service (loopback redirect, `http://127.0.0.1:<port>/callback`, as
RFC 8252), which in turn bounces to Volvo ID. The CLI stores only *our* access and
refresh tokens (e.g. OS keychain or `~/.go-volvo.yaml`), never Volvo's.

**CLI over SSH / headless: device authorization grant (RFC 8628)** — the same
"enter this code" flow GitHub CLI (`gh auth login`) and AWS (`aws sso login`) use.
`go-volvo login --device` (auto-selected when there's no `DISPLAY`/browser, e.g.
`SSH_CONNECTION` is set):

1. CLI `POST /device_authorization` → service returns `device_code`, a short
   `user_code` (e.g. `WDJB-MJHT`: 8 chars, no ambiguous letters), `verification_uri`
   (`https://<service>/device`), `verification_uri_complete`, `expires_in` (~10 min),
   `interval` (5 s).
2. CLI prints the code and URL (plus a terminal QR code of
   `verification_uri_complete` for phones) and starts polling `POST /token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code`.
3. User opens the URL on any device, confirms the code (the page shows the
   requesting host/IP and time so a phished code is obvious), then is sent through
   the normal Volvo ID login and allow-list check.
4. Poll responses follow the RFC: `authorization_pending`, `slow_down` (+5 s),
   `access_denied`, `expired_token`; on success the CLI gets our access + refresh
   tokens.

Service side: device codes stored in DynamoDB (TTL = `expires_in`), single-use,
user codes rate-limited and attempt-limited on `/device` (brute-force guard).
MCP clients keep using authorization code + PKCE; the device grant is for the CLI
and other browserless clients.

Requires: adding the service's callback URL to the published Volvo app's redirect
URIs (HTTPS; may need re-publishing).

### Tools (read-only, v1)

- `list_vehicles`
- `vehicle_status` — battery %, range, charging state/power/ETA, plugged-in
- `location`
- `doors_windows_locks`
- `warnings` — tyres, lights, service, fluids
- `odometer`, `statistics`
- `raw_get` — escape hatch for any Connected Vehicle GET endpoint (existing `raw` command)

## Alternative deployment

Run `go-volvo serve` at home (always on) and publish it via Cloudflare Tunnel.
The service still does its own OAuth (same flow), so Access is optional defence in depth. Same Claude.ai reach,
tokens never leave the house. Lambda is tidier if AWS is the preferred home.

## Open questions

- Does Volvo allow multiple redirect URIs on one published app (localhost CLI +
  cloud callback), or do we need a second app?
- Grant-period length for our published app, to size the re-login warning.
