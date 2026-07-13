package cookiecracker

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func TestDomainMatch(t *testing.T) {
	cases := []struct {
		cookieDomain string
		hostOnly     bool
		host         string
		want         bool
	}{
		{"example.com", true, "example.com", true},
		{"example.com", true, "www.example.com", false}, // host-only, no subdomain
		{".example.com", false, "example.com", true},
		{".example.com", false, "www.example.com", true},
		{".example.com", false, "www.notexample.com", false},
		{"example.com", false, "evilexample.com", false}, // suffix but not on dot boundary
		{".com", false, "example.com", true},             // spec allows; PSL not enforced here
	}
	for _, c := range cases {
		if got := domainMatch(c.cookieDomain, c.hostOnly, c.host); got != c.want {
			t.Errorf("domainMatch(%q, hostOnly=%v, %q) = %v, want %v",
				c.cookieDomain, c.hostOnly, c.host, got, c.want)
		}
	}
}

func TestPathMatch(t *testing.T) {
	cases := []struct {
		cookiePath, reqPath string
		want                bool
	}{
		{"/", "/", true},
		{"/", "/anything", true},
		{"/foo", "/foo", true},
		{"/foo", "/foo/bar", true},
		{"/foo", "/foobar", false},
		{"/foo/", "/foo/bar", true},
		{"/foo/bar", "/foo", false},
	}
	for _, c := range cases {
		if got := pathMatch(c.cookiePath, c.reqPath); got != c.want {
			t.Errorf("pathMatch(%q, %q) = %v, want %v", c.cookiePath, c.reqPath, got, c.want)
		}
	}
}

func TestSelect(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	future := now.Add(time.Hour)
	past := now.Add(-time.Hour)

	cookies := []Cookie{
		{Name: "session", Value: "abc", Domain: ".example.com", Path: "/", Expires: future},
		{Name: "host_only", Value: "1", Domain: "example.com", HostOnly: true, Path: "/", Expires: future},
		{Name: "secure_only", Value: "s", Domain: ".example.com", Path: "/", Secure: true, Expires: future},
		{Name: "expired", Value: "x", Domain: ".example.com", Path: "/", Expires: past},
		{Name: "deep", Value: "d", Domain: ".example.com", Path: "/admin", Expires: future},
		{Name: "other", Value: "o", Domain: ".other.com", Path: "/", Expires: future},
		{Name: "sess", Value: "z", Domain: ".example.com", Path: "/"}, // session cookie, no expiry
	}

	t.Run("https root", func(t *testing.T) {
		got := Select(cookies, mustURL(t, "https://www.example.com/"), now)
		names := names(got)
		assertHas(t, names, "session", "secure_only", "sess")
		assertHasNot(t, names, "host_only", "expired", "deep", "other")
	})

	t.Run("http drops secure", func(t *testing.T) {
		got := Select(cookies, mustURL(t, "http://www.example.com/"), now)
		assertHasNot(t, names(got), "secure_only")
		assertHas(t, names(got), "session")
	})

	t.Run("host-only exact host", func(t *testing.T) {
		got := Select(cookies, mustURL(t, "https://example.com/"), now)
		assertHas(t, names(got), "host_only", "session")
	})

	t.Run("path scoping and ordering", func(t *testing.T) {
		got := Select(cookies, mustURL(t, "https://www.example.com/admin/panel"), now)
		if len(got) == 0 || got[0].Name != "deep" {
			t.Fatalf("expected longest path /admin first, got %v", names(got))
		}
	})
}

func TestHeader(t *testing.T) {
	now := time.Now().Add(time.Hour)
	cookies := []Cookie{
		{Name: "a", Value: "1", Domain: ".example.com", Path: "/", Expires: now},
		{Name: "b", Value: "2", Domain: ".example.com", Path: "/", Expires: now},
	}
	got := Header(cookies, mustURL(t, "https://example.com/"))
	// Order is stable but by (equal) path length then creation; both share
	// path and zero creation, so insertion order is preserved.
	if got != "a=1; b=2" {
		t.Errorf("Header = %q, want %q", got, "a=1; b=2")
	}
}

func TestHTTPCookieConversion(t *testing.T) {
	exp := time.Unix(1_800_000_000, 0)
	c := Cookie{Name: "n", Value: "v", Domain: ".x.com", Path: "/p", Expires: exp,
		Secure: true, HTTPOnly: true, SameSite: http.SameSiteLaxMode}
	hc := c.HTTPCookie()
	if hc.Name != "n" || hc.Value != "v" || hc.Domain != ".x.com" || hc.Path != "/p" ||
		!hc.Secure || !hc.HttpOnly || hc.SameSite != http.SameSiteLaxMode || !hc.Expires.Equal(exp) {
		t.Errorf("unexpected http.Cookie: %+v", hc)
	}
}

func names(cs []Cookie) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Name
	}
	return out
}

func assertHas(t *testing.T, got []string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !contains(got, w) {
			t.Errorf("expected %q in %v", w, got)
		}
	}
}

func assertHasNot(t *testing.T, got []string, notWant ...string) {
	t.Helper()
	for _, w := range notWant {
		if contains(got, w) {
			t.Errorf("did not expect %q in %v", w, got)
		}
	}
}

func contains(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}
