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
//
// Cookie databases at schema version 24 and later (the meta table's "version"
// row) are supported: from that version Chromium prefixes each plaintext with
// SHA256(host_key) before encrypting it, and the reader removes that prefix
// after decrypting on every platform. Older schemas are read as before.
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
	// dec, when non-nil, overrides the OS-credential-store decryptor. It is a
	// seam for hermetic tests (which encrypt with a known key rather than the
	// real "<Browser> Safe Storage" secret); production code leaves it nil.
	dec decryptor
}

var _ cookiecracker.Browser = (*Extractor)(nil)

// New returns an extractor for the given variant. With no options it selects
// the most-recently-active profile — the one whose cookie store was written
// most recently — which for multi-profile installs is almost always the
// profile the user is currently browsing in. (The old behavior of always
// preferring "Default" would silently read a stale, signed-out profile.) Use
// WithProfile to force a specific profile by its directory name; enumerate the
// available profiles with Profiles.
func New(v Variant, opts ...Option) (*Extractor, error) {
	cfg := buildConfig(v, opts)
	profiles, err := discoverProfiles(v, cfg)
	if err != nil {
		return nil, err
	}
	if cfg.profileName != "" {
		for _, p := range profiles {
			if p.Name == cfg.profileName {
				return &Extractor{variant: v, profile: p}, nil
			}
		}
		return nil, fmt.Errorf("chromium: %s profile %q not found", v.Name, cfg.profileName)
	}
	return &Extractor{variant: v, profile: rankByRecency(profiles)[0]}, nil
}

// discoverProfiles returns every profile holding a cookie database across the
// variant's candidate roots, in profilesInRoot (Default-first) order.
func discoverProfiles(v Variant, cfg config) ([]Profile, error) {
	roots := cfg.roots(v)
	if len(roots) == 0 {
		return nil, fmt.Errorf("chromium: no %s installation found", v.Name)
	}
	var all []Profile
	for _, root := range roots {
		profiles, err := profilesInRoot(root)
		if err != nil {
			continue
		}
		all = append(all, profiles...)
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("chromium: no %s profile with cookies found", v.Name)
	}
	return all, nil
}

// Profiles returns all profiles (those holding a cookie database) for the given
// variant, ordered most-recently-active first — the same order New uses to
// pick its default. Use it to enumerate profiles and choose one to pass to
// WithProfile.
func Profiles(v Variant, opts ...Option) ([]Profile, error) {
	cfg := buildConfig(v, opts)
	profiles, err := discoverProfiles(v, cfg)
	if err != nil {
		return nil, err
	}
	return rankByRecency(profiles), nil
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
	dec := c.dec
	if dec == nil {
		ls, err := readLocalState(c.profile.UserDataDir)
		if err != nil {
			return nil, err
		}
		dec, err = newDecryptor(c.variant, ls)
		if err != nil {
			return nil, err
		}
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
