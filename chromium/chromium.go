// Package chromium extracts cookies from Chromium-family browsers (Google
// Chrome, Chromium, Microsoft Edge, Brave) and exposes them through the shared
// cookiecracker.Browser interface.
//
// Unlike Firefox, Chromium encrypts cookie values with a key derived from the
// OS credential store: the Secret Service keyring on Linux (with a hardcoded
// "peanuts" fallback when no keyring is present), the login Keychain on macOS,
// and DPAPI on Windows. Modern Windows Chrome (127+) additionally wraps the key
// with App-Bound Encryption (v20 cookies); those are not yet supported and
// yield ErrAppBound. See the plan/README for the deferred Windows helper.
package chromium

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ChristopherDavenport/cookiecracker"
)

// Option configures discovery/extraction.
type Option func(*config)

type config struct {
	root        string // explicit User Data dir
	profileName string // explicit profile (e.g. "Profile 1")
}

// WithRoot forces a specific "User Data" directory, skipping auto-detection.
func WithRoot(root string) Option { return func(c *config) { c.root = root } }

// WithProfile selects a specific profile by directory name (default: the first
// profile found, "Default" preferred).
func WithProfile(name string) Option { return func(c *config) { c.profileName = name } }

func buildConfig(v Variant, opts []Option) config {
	var c config
	for _, opt := range opts {
		opt(&c)
	}
	if c.root == "" {
		c.root = os.Getenv(envRoot(v))
	}
	return c
}

// envRoot is the per-variant override env var, e.g. COOKIECRACKER_CHROME_ROOT.
func envRoot(v Variant) string {
	return "COOKIECRACKER_" + strings.ToUpper(v.Name) + "_ROOT"
}

func (c config) roots(v Variant) []string {
	if c.root != "" {
		return []string{c.root}
	}
	var found []string
	for _, r := range v.userDataRoots() {
		if hasUserData(r) {
			found = append(found, r)
		}
	}
	return found
}

// Extractor is a cookiecracker.Browser backed by one Chromium-family profile.
type Extractor struct {
	variant Variant
	profile Profile
}

var _ cookiecracker.Browser = (*Extractor)(nil)

// New returns an extractor for the given variant's default profile.
func New(v Variant, opts ...Option) (*Extractor, error) {
	cfg := buildConfig(v, opts)
	roots := cfg.roots(v)
	if len(roots) == 0 {
		return nil, fmt.Errorf("chromium: no %s installation found", v.Name)
	}
	for _, root := range roots {
		profiles, err := profilesInRoot(root)
		if err != nil || len(profiles) == 0 {
			continue
		}
		if cfg.profileName != "" {
			for _, p := range profiles {
				if p.Name == cfg.profileName {
					return &Extractor{variant: v, profile: p}, nil
				}
			}
			continue
		}
		return &Extractor{variant: v, profile: profiles[0]}, nil
	}
	if cfg.profileName != "" {
		return nil, fmt.Errorf("chromium: %s profile %q not found", v.Name, cfg.profileName)
	}
	return nil, fmt.Errorf("chromium: no %s profile with cookies found", v.Name)
}

// FromProfile returns an extractor for a specific variant/profile (used in
// tests and advanced callers).
func FromProfile(v Variant, p Profile) *Extractor {
	return &Extractor{variant: v, profile: p}
}

// Convenience constructors.
func NewChrome(opts ...Option) (*Extractor, error)   { return New(Chrome, opts...) }
func NewChromium(opts ...Option) (*Extractor, error) { return New(Chromium, opts...) }
func NewEdge(opts ...Option) (*Extractor, error)     { return New(Edge, opts...) }
func NewBrave(opts ...Option) (*Extractor, error)    { return New(Brave, opts...) }

// Name implements cookiecracker.Browser (the variant name, e.g. "chrome").
func (c *Extractor) Name() string { return c.variant.Name }

// Profile returns the profile this extractor reads from.
func (c *Extractor) Profile() Profile { return c.profile }

// Cookies implements cookiecracker.Browser, decrypting every cookie in the
// profile. On modern Windows Chrome (App-Bound Encryption) this returns
// ErrAppBound; on a Windows profile read from a non-Windows host it returns
// ErrNeedsWindows.
func (c *Extractor) Cookies() ([]cookiecracker.Cookie, error) {
	ls, err := readLocalState(c.profile.UserDataDir)
	if err != nil {
		return nil, err
	}
	dec, err := newDecryptor(c.variant, ls)
	if err != nil {
		return nil, err
	}
	return readCookies(c.profile.CookieDB(), dec)
}

// CookiesForURL implements cookiecracker.Browser, returning only cookies that
// apply to u.
func (c *Extractor) CookiesForURL(u *url.URL) ([]cookiecracker.Cookie, error) {
	all, err := c.Cookies()
	if err != nil {
		return nil, err
	}
	return cookiecracker.Select(all, u, time.Now()), nil
}

// VariantByName looks up a registered variant by its name (chrome, chromium,
// edge, brave).
func VariantByName(name string) (Variant, bool) {
	for _, v := range variants {
		if v.Name == name {
			return v, true
		}
	}
	return Variant{}, false
}

func init() {
	for _, v := range variants {
		v := v
		cookiecracker.Register(v.Name, func() (cookiecracker.Browser, error) {
			return New(v)
		})
	}
}
