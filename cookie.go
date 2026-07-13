// Package cookiecracker extracts cookies from locally-installed browsers so
// that programs (for example MCP servers) can reuse a user's existing
// logged-in browser session to talk to websites, without a separate login
// flow.
//
// The first supported browser is Firefox, whose cookies are stored
// unencrypted in a SQLite database. See the firefox subpackage for extraction
// and this package for the browser-agnostic Cookie type plus net/http
// integration (Header, NewJar, NewClient).
package cookiecracker

import (
	"net/http"
	"time"
)

// Cookie is a browser-agnostic cookie. It carries everything needed to decide
// whether the cookie applies to a request (see Select) and to reconstruct a
// standard *http.Cookie.
type Cookie struct {
	Name  string
	Value string

	// Domain is the cookie's domain as stored by the browser. For a
	// "domain cookie" it keeps the leading dot (".example.com"); for a
	// host-only cookie it is the bare host ("example.com").
	Domain string
	// Path is the cookie's path attribute ("/" by default).
	Path string

	// Expires is the expiry time. The zero value means a session cookie
	// (no persistent expiry).
	Expires time.Time

	Secure   bool
	HTTPOnly bool
	SameSite http.SameSite

	// HostOnly is true when the cookie applies only to an exact host match
	// (the stored host had no leading dot).
	HostOnly bool

	// OriginAttributes is the browser's partition/container key, e.g.
	// "^userContextId=2" for a Firefox multi-account container. Empty for
	// the default container.
	OriginAttributes string

	Created  time.Time
	Accessed time.Time
}

// Expired reports whether the cookie has a persistent expiry that is at or
// before now. Session cookies (zero Expires) are never considered expired.
func (c Cookie) Expired(now time.Time) bool {
	return !c.Expires.IsZero() && !c.Expires.After(now)
}

// HTTPCookie converts c to a standard *http.Cookie suitable for use with
// net/http.
func (c Cookie) HTTPCookie() *http.Cookie {
	hc := &http.Cookie{
		Name:     c.Name,
		Value:    c.Value,
		Path:     c.Path,
		Domain:   c.Domain,
		Secure:   c.Secure,
		HttpOnly: c.HTTPOnly,
		SameSite: c.SameSite,
	}
	if !c.Expires.IsZero() {
		hc.Expires = c.Expires
	}
	return hc
}
