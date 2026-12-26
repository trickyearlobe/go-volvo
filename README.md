# go-volvo

[![CI](https://github.com/trickyearlobe/go-volvo/actions/workflows/ci.yml/badge.svg)](https://github.com/trickyearlobe/go-volvo/actions/workflows/ci.yml)
[![CodeQL](https://github.com/trickyearlobe/go-volvo/actions/workflows/codeql.yml/badge.svg)](https://github.com/trickyearlobe/go-volvo/actions/workflows/codeql.yml)

A command-line tool for the [Volvo Cars APIs](https://developer.volvocars.com):
sign in with your Volvo ID, read your car's data, and send raw API requests.

It also measures how Volvo ID sign-ins behave: which scopes an application may
have, whether "Remember me" works, and how long a session really lasts. That
helps with problems like [home-assistant/core#199268](https://github.com/home-assistant/core/issues/199268),
where Volvo sessions end after 12 hours.

> [!IMPORTANT]
> go-volvo has only been tested on macOS so far. The Linux and Windows builds
> are made by the same pipeline but have not been tried on real machines.
> Bug reports from any platform are welcome: please
> [open an issue](https://github.com/trickyearlobe/go-volvo/issues).

## Install

You don't need to compile anything: ready-made binaries for macOS, Linux and
Windows (Intel and ARM) are on the
**[releases page](https://github.com/trickyearlobe/go-volvo/releases/latest)**.
Download the archive for your system, unpack it, and put `go-volvo` on your
`PATH`. Each release has a `SHA256SUMS` file and build provenance
attestations ([how to check them](TECH-DETAILS.md#continuous-integration-and-releases)).
Builds of every change on `main` are also attached to its
[CI run](https://github.com/trickyearlobe/go-volvo/actions/workflows/ci.yml)
(sign in to GitHub to download them).

On macOS, a downloaded binary is quarantined; allow it with:

```bash
xattr -d com.apple.quarantine go-volvo
```

### Build from source

With [Go](https://go.dev/dl/) 1.25 or newer:

```bash
go install github.com/trickyearlobe/go-volvo@latest
```

or from a clone:

```bash
git clone https://github.com/trickyearlobe/go-volvo.git
cd go-volvo
go build .        # makes ./go-volvo
go test ./...     # optional; the browser tests need Chrome
```

### Tab completion

```bash
go-volvo autocomplete
```

installs tab completion for your shell (zsh, bash or fish; for PowerShell it
prints the line to add to your profile). Open a new terminal and press Tab
after `go-volvo ` to see the commands, flags, profiles, scope presets and
your cars' VINs.

`login --browser` needs Google Chrome (or Edge or Brave, see
[TECH-DETAILS.md](TECH-DETAILS.md#go-volvos-browser-window)).

> [!WARNING]
> `login --browser` controls a Chrome window through Chrome's automation
> interface. Volvo may detect this "automated activity" and refuse the sign-in,
> or flag your Volvo ID. Its developer portal already blocks automated
> browsers. Use it at your own risk; `login --private` signs in through your
> usual browser instead.

## Set up

The quickest way is the guided setup:

```bash
go-volvo setup
```

It opens the Volvo developer portal, tells you what to create there, asks for
the application's VCC API key, client ID and client secret (the secret is not
shown as you type), signs you in, and lists your cars to show it all works.
Run it again to change anything; Enter keeps a saved value.

The portal itself can't be automated (it blocks automated browsers), so you
create and publish the application there by hand. The same steps without the
wizard:

1. Sign in to the [Volvo developer portal](https://developer.volvocars.com/account/)
   with your Volvo ID (`go-volvo portal` opens it) and create an application.
   Note its VCC API key.
2. To use your own car, publish the application in the portal, with the
   callback URL `https://localhost:8089/callback`. Note the client ID and
   client secret. (Without publishing, you can use a 30-minute test token from
   `go-volvo portal test-tokens`.)
3. Save the credentials and sign in:

   ```bash
   go-volvo credentials --client-id YOUR_CLIENT_ID --client-secret YOUR_SECRET --vcc-api-key YOUR_KEY
   go-volvo login --browser
   ```

   Tick **Remember me** when you sign in, or the session ends after 12 hours.
   The first login works out which scopes your application may have and
   requests all of them.

## Use

```bash
go-volvo vehicles                              # your cars
go-volvo dump --vin YOUR_VIN                   # everything the API tells about one car
go-volvo raw get /connected-vehicle/v2/vehicles
go-volvo raw post /some/endpoint --data '{"key": "value"}'
go-volvo refresh                               # refresh the access token by hand
go-volvo status                                # credentials, sessions and refresh history
```

Access tokens last only 5 minutes, so `vehicles`, `dump` and `raw` refresh
an expired one by themselves before calling the API.

Every command says which credentials it uses. The config file
(`~/.go-volvo.yaml`, or `--config`) holds two sets side by side: `legacy` for
applications made before Volvo's 2026 sign-in migration (client IDs starting
`dc-`) and `new` for later ones (`vid-dc-`). `go-volvo use legacy|new` picks
the default; `-p legacy|new` picks it for one command.

| Command | What it does |
|---|---|
| `setup` | Guided setup: portal, credentials, sign-in and a test |
| `credentials` | Save a client ID, secret, VCC API key or test token |
| `login` | Sign in with your Volvo ID (`--browser`, `--private`, `--scope`) |
| `refresh` | Get a new access token with the refresh token |
| `vehicles`, `dump`, `raw` | Call the Volvo APIs |
| `status` | Both sets of credentials, the session type and every refresh |
| `use`, `import` | Choose the default credentials; copy them from another config file |
| `scopes` | Show or change the scopes that `login` requests |
| `check-scopes` | Ask Volvo ID which scopes your application may request, without signing in |
| `watch` | Refresh on a schedule and record when the session ends |
| `jwt` | Decode the access or refresh token |
| `portal` | Open the developer portal in your browser |
| `autocomplete` | Install tab completion for your shell |

`go-volvo <command> --help` has the details.

### Testing Volvo ID sessions

To check whether "Remember me" works for your account, and especially from
the Americas, where sessions have been seen to end after 12 hours anyway:

```bash
go-volvo login --browser      # tick Remember me; it records the region and the box
go-volvo watch                # refresh every 20 minutes until the session ends
go-volvo status --markdown    # a report without tokens or secrets, for an issue
```

## Contributing

Issues are welcome: bugs, Volvo API changes, and session test results. Pull
requests are not accepted. See [CONTRIBUTING.md](CONTRIBUTING.md).

## More

- [TECH-DETAILS.md](TECH-DETAILS.md): how it works, the config file, the
  sign-in details, building and releasing.
- [CONDITIONS.md](CONDITIONS.md): use at your own risk. go-volvo can lock,
  unlock and start cars. It is not affiliated with Volvo Cars.
- License: [Apache 2.0](LICENSE).
