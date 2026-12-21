# cookiecracker

A Go library for extracting cookies from a locally-installed browser and reusing
them with `net/http`. The goal is to let a program (for example an
[MCP](https://modelcontextprotocol.io) server) talk to websites **as the user's
already-logged-in browser session** — no separate OAuth or login flow.

Supported browsers:
- **Firefox** — cookies stored *unencrypted* in SQLite.
- **Chromium family** (Google Chrome, Chromium, Microsoft Edge, Brave) — cookie
  values are encrypted with a key from the OS credential store; see
  [Chromium & keychain access](#chromium--keychain-access).

Both are exposed through the same `cookiecracker.Browser` interface.

## Install

```sh
go get github.com/ChristopherDavenport/cookiecracker
```

This is a **private** module, so tell the Go toolchain to bypass the public
proxy and checksum database for it (otherwise `go get` fails with a 404 from
the proxy):

```sh
go env -w GOPRIVATE=github.com/ChristopherDavenport/*
```

You'll also need Git configured to authenticate to GitHub (SSH key, or a
credential helper for HTTPS). For CI, set `GOPRIVATE` as an environment
variable instead of `go env -w`.

Dependencies: [`modernc.org/sqlite`](https://pkg.go.dev/modernc.org/sqlite)
(pure Go — no cgo), plus `golang.org/x/crypto` and (Linux keyring)
`github.com/godbus/dbus/v5` for Chromium decryption.

## Quick start

Make an authenticated request using your browser's cookies:

```go
import (
    "net/http"
    "net/url"

    "github.com/ChristopherDavenport/cookiecracker"
    "github.com/ChristopherDavenport/cookiecracker/firefox"
)

ff, _ := firefox.New()                       // default Firefox profile
u, _ := url.Parse("https://github.com/")
cookies, _ := ff.CookiesForURL(u)            // only cookies that apply to the URL

client := cookiecracker.NewClient(cookies)   // *http.Client with a cookie jar
resp, _ := client.Get("https://github.com/") // request carries your session
```

Or build a raw `Cookie:` header:

```go
header := cookiecracker.Header(cookies, u)   // "a=1; b=2; ..."
req.Header.Set("Cookie", header)
```

Or list everything:

```go
all, _ := ff.Cookies()
for _, c := range all {
    fmt.Println(c.Domain, c.Name)
}
```

The Chromium API mirrors Firefox:

```go
import "github.com/ChristopherDavenport/cookiecracker/chromium"

ch, _ := chromium.NewChrome()                // or NewEdge / NewChromium / NewBrave
cookies, err := ch.CookiesForURL(u)          // decrypts values via the OS keychain
```

### Profile selection

A single browser install usually has several profiles (`Default`, `Profile 1`,
…). With no option, `chromium.New` / `NewChrome` picks the
**most-recently-active** profile — the one whose cookie store was written most
recently, which is almost always the profile you're currently browsing in.
(This matters: the `Default` profile is often a stale, signed-out one.)

Enumerate profiles or pin a specific one:

```go
profiles, _ := chromium.Profiles(chromium.Chrome)  // most-recent first
for _, p := range profiles {
    when, _ := p.CookieDBModTime()
    fmt.Println(p.Name, when)
}

ch, _ := chromium.NewChrome(chromium.WithProfile("Profile 3"))
```

## Chromium & keychain access

Chromium encrypts every cookie value with a key derived from the OS credential
store. What each platform needs, and whether the library can decrypt offline:

| OS / mode | Key source | Cookie prefix | Supported |
|---|---|---|---|
| Linux + keyring | Secret Service item "*Browser* Safe Storage" (pure-Go D-Bus) | `v11` | ✅ |
| Linux, no keyring | hardcoded password `peanuts` | `v10` | ✅ |
| macOS | login Keychain "*Browser* Safe Storage" (via `security`) | `v10` | ✅ |
| Windows (legacy) | DPAPI over `Local State` `os_crypt.encrypted_key` | `v10` | ✅ (run **on Windows**) |
| Windows (modern, Chrome 127+) | **App-Bound Encryption** — Chrome Elevation COM service | `v20` | ❌ `ErrAppBound` |

Notes:
- Cookie databases at schema version 24 and later (`meta.version >= 24`) are
  supported. From that version Chromium prepends `SHA256(host_key)` to each
  cookie's plaintext before encrypting it; the library strips that prefix after
  decrypting, on every platform. Older schemas are read unchanged.
- Linux keyring access uses the D-Bus Secret Service directly (no `secret-tool`
  dependency) and falls back to `peanuts` when no keyring is running.
- Windows DPAPI decryption only works when the program itself runs on Windows;
  reading a Windows profile from **WSL/Linux** returns `ErrNeedsWindows`.
- **App-Bound Encryption (v20)** — used by up-to-date Windows Chrome/Edge — is
  **not yet supported**. Decrypting it requires a Windows-side helper that calls
  Chrome's `IElevator` COM service; `Cookies()` returns `ErrAppBound` so callers
  can detect and message this. This is a planned follow-up.

## How it works

- **Profile discovery** (`firefox` package) parses `profiles.ini`, honoring the
  per-installation default (`[Install*]` section) with a fallback to the legacy
  `Default=1` profile. Standard locations are searched per-OS (Linux incl.
  snap/flatpak, macOS, Windows), and under **WSL** the Windows-side profile on
  `/mnt/<drive>` is discovered automatically.
- **WAL-safe reads**: `cookies.sqlite` and its `-wal`/`-shm` sidecars are copied
  to a temp directory and opened there, so extraction works even while Firefox
  is running and holding the database. (Falls back to a read-only immutable open
  if copying fails.)
- **RFC 6265 selection** (`Select`) applies domain matching (including Firefox
  leading-dot domain cookies), path matching, `Secure`-on-`https`-only, and
  expiry filtering, so the cookies you get are exactly what a browser would send.

## API surface

Package `cookiecracker`:

- `type Cookie` — browser-agnostic cookie; `HTTPCookie()`, `Expired(now)`.
- `Select(cookies, u, now) []Cookie` — RFC 6265 selection for a URL.
- `Header(cookies, u) string` — `Cookie:` header value.
- `NewJar(cookies) *Jar` / `NewClient(cookies) *http.Client` — `net/http` integration.
- `type Browser` interface + `Register` / `Open` / `AllCookies` — multi-browser registry.

Package `cookiecracker/firefox`:

- `New(opts...) (*Firefox, error)` — extractor for the default profile.
- `Profiles(opts...)` / `DefaultProfile(opts...)` / `FromProfile(p)`.
- `WithRoot(path)` option and `COOKIECRACKER_FIREFOX_ROOT` env var to override
  the Firefox root directory.

Package `cookiecracker/chromium`:

- `NewChrome/NewEdge/NewChromium/NewBrave(opts...) (*Extractor, error)`, or
  `New(variant, opts...)` with `chromium.Chrome`/`Edge`/`Chromium`/`Brave`.
  Defaults to the most-recently-active profile.
- `Profiles(variant, opts...) ([]Profile, error)` — enumerate profiles,
  most-recently-active first; `Profile.CookieDBModTime()` reports last activity.
- `WithRoot(userDataDir)` / `WithProfile(name)` options; per-browser
  `COOKIECRACKER_<BROWSER>_ROOT` env var (e.g. `COOKIECRACKER_CHROME_ROOT`).
- `ErrAppBound` / `ErrNeedsWindows` sentinels for undecryptable Windows cookies.

## Overriding the profile location

```go
ff, _ := firefox.New(firefox.WithRoot("/mnt/c/Users/You/AppData/Roaming/Mozilla/Firefox"))
```

or set `COOKIECRACKER_FIREFOX_ROOT`.

## Example CLI

```sh
go run ./examples/dump -url https://github.com          # cookies + Cookie header for a URL
go run ./examples/dump                                   # every cookie (names only)
go run ./examples/dump -url https://github.com -values   # include values (sensitive!)
go run ./examples/dump -browser chrome -url https://github.com   # Chrome (Edge/Chromium/Brave too)
go run ./examples/dump -browser chrome -list-profiles    # list profiles, most-recent first
go run ./examples/dump -browser chrome -profile "Profile 3" -url https://meet.google.com
```

Without `-profile`, chromium browsers auto-select the most-recently-active
profile; use `-list-profiles` to see the choices.

## Security note

Cookie values are credentials. This library reads your own browser's cookies on
your own machine; treat extracted values (and any `Cookie:` header built from
them) as secrets — don't log them, and only send them to the sites they belong
to.

## License

Released under the [MIT License](LICENSE).
