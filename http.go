package cookiecracker

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Header builds the value of a Cookie request header ("a=1; b=2") from the
// cookies that apply to u. It returns "" when no cookie matches.
func Header(cookies []Cookie, u *url.URL) string {
	matched := Select(cookies, u, time.Now())
	if len(matched) == 0 {
		return ""
	}
	parts := make([]string, 0, len(matched))
	for _, c := range matched {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// Jar is an http.CookieJar backed by a fixed set of browser-extracted cookies.
// On each request it selects the applicable cookies with Select, so Firefox
// domain cookies (leading dot) and Secure/path rules are honored. Cookies set
// by server responses (Set-Cookie) are also stored, so a client behaves like a
// normal session for the lifetime of the jar.
type Jar struct {
	mu      sync.Mutex
	cookies []Cookie
}

var _ http.CookieJar = (*Jar)(nil)

// NewJar returns a Jar seeded with the given browser cookies.
func NewJar(cookies []Cookie) *Jar {
	cp := make([]Cookie, len(cookies))
	copy(cp, cookies)
	return &Jar{cookies: cp}
}

// Cookies implements http.CookieJar.
func (j *Jar) Cookies(u *url.URL) []*http.Cookie {
	j.mu.Lock()
	snapshot := make([]Cookie, len(j.cookies))
	copy(snapshot, j.cookies)
	j.mu.Unlock()

	matched := Select(snapshot, u, time.Now())
	out := make([]*http.Cookie, 0, len(matched))
	for _, c := range matched {
		out = append(out, &http.Cookie{Name: c.Name, Value: c.Value})
	}
	return out
}

// SetCookies implements http.CookieJar, storing cookies from server responses.
func (j *Jar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if u == nil {
		return
	}
	host := strings.ToLower(u.Hostname())
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, hc := range cookies {
		c := Cookie{
			Name:     hc.Name,
			Value:    hc.Value,
			Path:     hc.Path,
			Secure:   hc.Secure,
			HTTPOnly: hc.HttpOnly,
			SameSite: hc.SameSite,
			Expires:  hc.Expires,
		}
		if c.Path == "" {
			c.Path = "/"
		}
		if hc.Domain == "" {
			c.Domain = host
			c.HostOnly = true
		} else {
			c.Domain = strings.ToLower(hc.Domain)
			c.HostOnly = !strings.HasPrefix(hc.Domain, ".")
		}
		j.upsert(c)
	}
}

// upsert replaces an existing cookie with the same identity (name, domain,
// path) or appends a new one. Caller holds j.mu.
func (j *Jar) upsert(c Cookie) {
	for i, existing := range j.cookies {
		if existing.Name == c.Name &&
			strings.TrimPrefix(existing.Domain, ".") == strings.TrimPrefix(c.Domain, ".") &&
			existing.Path == c.Path {
			j.cookies[i] = c
			return
		}
	}
	j.cookies = append(j.cookies, c)
}

// NewClient returns an *http.Client whose jar is seeded with the given browser
// cookies. Requests made with it automatically carry the matching cookies.
func NewClient(cookies []Cookie) *http.Client {
	return &http.Client{Jar: NewJar(cookies)}
}
