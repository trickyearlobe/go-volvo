# go-volvo technical details

## Volvo ID servers

Volvo moved its OAuth 2.0 sign-in from PingFederate at
`volvoid.eu.volvocars.com` to Keycloak at `auth.volvocars.com`
(realm `volvocars`). The old server is removed after 31 January 2027.

| | Legacy | New |
|---|---|---|
| Client IDs | `dc-…` | `vid-dc-…`, `vid-dcr-…` |
| Authorize | `https://volvoid.eu.volvocars.com/as/authorization.oauth2` | `https://auth.volvocars.com/realms/volvocars/protocol/openid-connect/auth` |
| Token | `https://volvoid.eu.volvocars.com/as/token.oauth2` | `https://auth.volvocars.com/realms/volvocars/protocol/openid-connect/token` |
| Client authentication | `client_id` and `client_secret` in the form body | HTTP Basic |

Both use the authorization code flow with PKCE (S256). The new server rotates
refresh tokens: every refresh returns a new refresh token and invalidates the
old one, so two programs must never share one sign-in.

Americas accounts sign in through a second Keycloak, `auth.us.volvocars.com`,
which `auth.volvocars.com` federates to after "Choose where to sign in".

### Session lengths

Volvo's documentation gives these limits for the sign-in session behind a
refresh token. Keycloak reports the time left in `refresh_expires_in`:
whichever of the idle limit and the maximum ends first.

| Session | Idle limit | Maximum | `refresh_expires_in` |
|---|---|---|---|
| Default | 60 minutes | 12 hours | about 3600 |
| Remember me | 90 days | 180 days | about 7776000 |

Every refresh resets the idle limit, never the maximum.

Access tokens from the new server last 5 minutes. Before each API request,
go-volvo refreshes the access token when it has expired or has less than a
minute left (`ensureFreshToken` in `cmd/raw.go`), saves the new tokens, and
records the refresh in the history. A 401 from the API prints a hint to
refresh or sign in again. go-volvo prints the
session type after each sign-in and refresh (`sessionVerdict` in
`cmd/auth.go`).

What was found in testing (December 2026, UK account, published `vid-dcr-`
application):

- `offline_access` is refused with `invalid_scope` for published applications.
- Keycloak only shows the "Remember me" box when the browser has no Volvo ID
  session. With a session, the sign-in goes straight through and gives a
  default session; `prompt=login` shows a re-login form without the box.
- A "Remember me" session still refreshed 36 hours after sign-in, and each
  refresh reset `refresh_expires_in` to 90 days.
- Americas users report 3600 even with the box ticked; that is what the
  session tests are for.

## Config file

`~/.go-volvo.yaml` (or `--config`), written with mode 0600 because it holds
secrets and tokens:

```yaml
profile: new                 # the default set of credentials
profiles:
  legacy:
    clientid: dc-…
    clientsecret: …
    vccapikey: …
    token: …                 # access token
    refreshtoken: …
    tokenexpiresat: 1798287489
    refreshtokenexpiresat: 0
  new:
    clientid: vid-dcr-…
    …
    scope: openid conve:…    # scopes in the current token
    requestscopes: openid …  # scopes login requests
    requestscopessource: discovered 2026-12-26
    signedinat: "2026-12-26T12:40:45Z"
    signinevidence: {…}      # what the go-volvo browser saw at sign-in
    history: [{at, event, refreshexpiresin, error}, …]
tlscert: …                   # self-signed certificate for the local callback
tlskey: …
```

When the config is loaded (`cmd/profile.go`), the selected profile is copied
onto top-level keys, so commands read `viper.GetString("token")`.
`saveConfig` copies them back under `profiles.<name>` and writes the file
without the top-level copies. A config file from an older version, with
top-level keys only, is moved into the profile its client ID belongs to the
next time it is saved.

The history keeps the last 500 sign-ins and refreshes of a profile, and
starts again at each sign-in.

## Scopes

`go-volvo check-scopes` asks Volvo ID which scopes an application may request,
without signing in. It sends the authorize request without cookies and does
not follow redirects. Keycloak checks the scopes before it shows the sign-in
page:

- a redirect back to the callback URL with `error=invalid_scope` means refused;
- the sign-in page, or a redirect to it, means accepted.

The scopes to check come from the server's discovery document
(`/.well-known/openid-configuration`, `scopes_supported`; 122 scopes on the
new server). The checks run four at a time.

When a profile has no saved login scopes, `login` runs this check, requests
every accepted scope except `acr` and `basic` (every client may request them,
and they give no API access), and saves the list. An application therefore
gets everything Volvo allows it and nothing that would make the sign-in fail.
The legacy server cannot be checked this way, so there `login` requests the
Connected Vehicle API scopes. `go-volvo scopes discover` checks again, for
example after enabling another API in the portal.

Accepted only means Volvo ID lets the application ask. The user still agrees
at sign-in, and the token's `scope` lists what was granted.

## go-volvo's browser window

`login --browser` drives Chrome through the Chrome DevTools Protocol with
[chromedp](https://github.com/chromedp/chromedp) (`cmd/browser.go`):

1. Chrome does not allow remote control of the everyday profile, so go-volvo
   starts a visible window with its own profile in `~/.go-volvo/browser`
   (`--browser-profile`). `--browser-path` points it at Edge or Brave.
2. It deletes the cookies of the Volvo ID hosts (`auth.volvocars.com`,
   `auth.us.volvocars.com`, `volvoid.eu.volvocars.com`), on every path; the
   Keycloak session cookies live under `/realms/volvocars/`. `--keep-session`
   skips this.
3. It intercepts requests to the callback URL with the Fetch domain, reads the
   code, and answers them itself, so no local web server or certificate is
   needed.
4. While the user signs in, it records the hosts of the page loads and polls
   the page for a password field and the "Remember me" box
   (`#rememberMe`, or a checkbox labelled Remember).

The user always types their own password; go-volvo never fills it in. The
result is saved as `signinevidence` and shown by `status --markdown`.

The window is visibly under automated control: Chrome shows a banner, and
pages can tell. go-volvo makes no attempt to hide that. Volvo ID has allowed
these sign-ins so far, but Volvo may start to detect "automated activity" and
refuse them or flag the account, as its developer portal already does. Then
use `login --private`, which signs in through the user's usual browser.

The developer portal (`developer.volvocars.com`) is behind bot protection that
refuses automated browsers, so `go-volvo portal` only opens it in the user's
usual browser.

Without `--browser`, `login` starts an HTTPS server on the port of the
callback URL with a self-signed certificate (saved in the config file), and
opens the sign-in page in the default browser, or with `--private` in a
private window of Chrome, Edge or Firefox.

## Code layout

| File | Contents |
|---|---|
| `cmd/root.go` | Root command, global flags, config loading |
| `cmd/profile.go` | Profiles, saving the config, history |
| `cmd/auth.go` | Volvo ID servers, token requests, session types |
| `cmd/login.go`, `cmd/refresh.go` | Sign-in and refresh |
| `cmd/browser.go` | go-volvo's browser window |
| `cmd/scopes.go`, `cmd/checkscopes.go` | Login scopes and the scope check |
| `cmd/status.go`, `cmd/watch.go` | Status, reports and session measurement |
| `cmd/raw.go`, `cmd/vehicles.go`, `cmd/dump.go` | API requests |
| `cmd/credentials.go`, `cmd/import.go`, `cmd/portal.go`, `cmd/jwt.go` | The other commands |
| `cmd/setup.go` | The guided setup wizard |
| `cmd/autocomplete.go`, `cmd/completion.go` | Installing tab completion; completion of flag values and arguments |
| `cmd/version.go` | `--version`, set by the release build |

## Building and testing

```bash
go build .
go vet ./...
go test ./...
```

The tests in `cmd/browser_test.go` start a headless Chrome against a fake
sign-in page; they are skipped when Chrome is not installed. Nothing in the
tests talks to Volvo.

## Continuous integration and releases

`.github/workflows/ci.yml` runs on every push and pull request:

- `go mod verify` checks the downloaded modules against `go.sum`, and a
  `go mod tidy` check keeps `go.mod` and `go.sum` exact;
- `go vet` and `go test`;
- [govulncheck](https://go.dev/doc/security/vuln/) reports known
  vulnerabilities in the code paths go-volvo uses, in its dependencies and in
  the Go standard library;
- builds for macOS, Linux and Windows on amd64 and arm64 with the latest Go
  release, `CGO_ENABLED=0` and `-trimpath`, and keeps them as workflow
  artifacts.

Pushing a tag `v*` also publishes a GitHub release with the archives, a
`SHA256SUMS` file, and a signed build provenance attestation for each file.
Check a download with:

```bash
gh attestation verify go-volvo-v1.2.3-darwin-arm64.tar.gz --repo trickyearlobe/go-volvo
```

To release:

```bash
git tag -a v1.2.3 -m "v1.2.3"
git push origin v1.2.3
```

Other supply-chain and security checks:

- `.github/workflows/codeql.yml`: CodeQL security analysis (the
  `security-extended` queries) on pushes, pull requests and weekly.
- `.github/workflows/dependency-review.yml`: blocks pull requests, such as
  Dependabot's, that add vulnerable dependencies or unexpected licences.
- `.github/dependabot.yml`: weekly updates for Go modules and GitHub Actions.
- Every action is pinned to a commit SHA, workflows get read-only tokens
  unless a job needs more, and checkouts do not keep credentials.
