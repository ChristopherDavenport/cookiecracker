package cookiecracker

import (
	"net/url"
	"sort"
	"strings"
	"time"
)

// domainMatch implements the RFC 6265 §5.1.3 domain matching rule, extended to
// understand a leading dot on cookieDomain (Firefox stores domain cookies with
// a leading dot). host must already be lower-cased and free of a port.
func domainMatch(cookieDomain string, hostOnly bool, host string) bool {
	cd := strings.ToLower(strings.TrimPrefix(cookieDomain, "."))
	if cd == "" {
		return false
	}
	if host == cd {
		return true
	}
	if hostOnly {
		// Host-only cookies require an exact host match.
		return false
	}
	// Suffix match: host is a subdomain of the cookie domain, and the
	// character just before the suffix is a dot (so "foobar.com" does not
	// match "bar.com").
	return strings.HasSuffix(host, "."+cd)
}

// pathMatch implements the RFC 6265 §5.1.4 path matching rule.
func pathMatch(cookiePath, requestPath string) bool {
	if cookiePath == "" {
		cookiePath = "/"
	}
	if requestPath == "" {
		requestPath = "/"
	}
	if requestPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(requestPath, cookiePath) {
		return false
	}
	// Either the cookie path ends in "/", or the next char in the request
	// path is "/".
	if strings.HasSuffix(cookiePath, "/") {
		return true
	}
	return requestPath[len(cookiePath)] == '/'
}

// Select returns the cookies from the input that apply to u at time now,
// following RFC 6265: expired cookies are dropped, Secure cookies are excluded
// for non-secure (plain http) requests, and domain/path matching is applied.
// The result is sorted with longer paths first (and, as a tie-breaker, earlier
// creation first), matching the Cookie-header ordering browsers use.
func Select(cookies []Cookie, u *url.URL, now time.Time) []Cookie {
	if u == nil {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	secureReq := u.Scheme == "https"
	reqPath := u.Path
	if reqPath == "" {
		reqPath = "/"
	}

	var out []Cookie
	for _, c := range cookies {
		if c.Expired(now) {
			continue
		}
		if c.Secure && !secureReq {
			continue
		}
		if !domainMatch(c.Domain, c.HostOnly, host) {
			continue
		}
		if !pathMatch(c.Path, reqPath) {
			continue
		}
		out = append(out, c)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Path) != len(out[j].Path) {
			return len(out[i].Path) > len(out[j].Path)
		}
		return out[i].Created.Before(out[j].Created)
	})
	return out
}
