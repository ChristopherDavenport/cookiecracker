package firefox

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ChristopherDavenport/cookiecracker"
	"github.com/ChristopherDavenport/cookiecracker/internal/browserdb"
)

// EnvRoot is the environment variable that overrides Firefox root discovery.
const EnvRoot = "COOKIECRACKER_FIREFOX_ROOT"

// Option configures Firefox discovery/extraction.
type Option func(*config)

type config struct {
	root string // explicit Firefox root, if set
}

func buildConfig(opts []Option) config {
	var c config
	for _, opt := range opts {
		opt(&c)
	}
	if c.root == "" {
		c.root = os.Getenv(EnvRoot)
	}
	return c
}

// roots returns the ordered list of Firefox roots to consider, honoring an
// explicit/environment override and otherwise falling back to auto-detected
// candidate roots that actually contain a profiles.ini.
func (c config) roots() []string {
	if c.root != "" {
		return []string{c.root}
	}
	var found []string
	for _, r := range candidateRoots() {
		if hasProfiles(r) {
			found = append(found, r)
		}
	}
	return found
}

// WithRoot forces extraction to use the given Firefox root directory (the one
// containing profiles.ini), skipping auto-detection.
func WithRoot(root string) Option {
	return func(c *config) { c.root = root }
}

// Firefox is a cookiecracker.Browser backed by a single Firefox profile.
type Firefox struct {
	profile Profile
}

var _ cookiecracker.Browser = (*Firefox)(nil)

// New returns a Firefox extractor for the installation's default profile.
func New(opts ...Option) (*Firefox, error) {
	p, err := DefaultProfile(opts...)
	if err != nil {
		return nil, err
	}
	return &Firefox{profile: p}, nil
}

// FromProfile returns a Firefox extractor for a specific profile.
func FromProfile(p Profile) *Firefox {
	return &Firefox{profile: p}
}

// Name implements cookiecracker.Browser.
func (f *Firefox) Name() string { return "firefox" }

// Profile returns the profile this extractor reads from.
func (f *Firefox) Profile() Profile { return f.profile }

// Cookies implements cookiecracker.Browser, returning every cookie in the
// profile.
func (f *Firefox) Cookies() ([]cookiecracker.Cookie, error) {
	db, cleanup, err := browserdb.Open(f.profile.CookieDB())
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return queryCookies(db)
}

// CookiesForURL implements cookiecracker.Browser, returning only the cookies
// that apply to u.
func (f *Firefox) CookiesForURL(u *url.URL) ([]cookiecracker.Cookie, error) {
	all, err := f.Cookies()
	if err != nil {
		return nil, err
	}
	return cookiecracker.Select(all, u, time.Now()), nil
}

func init() {
	cookiecracker.Register("firefox", func() (cookiecracker.Browser, error) {
		return New()
	})
}

const selectCookies = `
SELECT name, value, host, path, expiry, isSecure, isHttpOnly, sameSite,
       originAttributes, creationTime, lastAccessed
FROM moz_cookies`

func queryCookies(db *sql.DB) ([]cookiecracker.Cookie, error) {
	rows, err := db.Query(selectCookies)
	if err != nil {
		return nil, fmt.Errorf("firefox: query cookies: %w", err)
	}
	defer rows.Close()

	var cookies []cookiecracker.Cookie
	for rows.Next() {
		var (
			name, value, host, path, originAttrs   sql.NullString
			expiry, isSecure, isHTTPOnly, sameSite sql.NullInt64
			creationTime, lastAccessed             sql.NullInt64
		)
		if err := rows.Scan(&name, &value, &host, &path, &expiry, &isSecure,
			&isHTTPOnly, &sameSite, &originAttrs, &creationTime, &lastAccessed); err != nil {
			return nil, fmt.Errorf("firefox: scan cookie: %w", err)
		}

		hostStr := strings.ToLower(host.String)
		cookies = append(cookies, cookiecracker.Cookie{
			Name:             name.String,
			Value:            value.String,
			Domain:           hostStr,
			HostOnly:         !strings.HasPrefix(hostStr, "."),
			Path:             path.String,
			Expires:          firefoxExpiry(expiry.Int64),
			Secure:           isSecure.Int64 != 0,
			HTTPOnly:         isHTTPOnly.Int64 != 0,
			SameSite:         firefoxSameSite(sameSite.Int64),
			OriginAttributes: originAttrs.String,
			Created:          microTime(creationTime.Int64),
			Accessed:         microTime(lastAccessed.Int64),
		})
	}
	return cookies, rows.Err()
}

// firefoxExpiry converts a moz_cookies.expiry value to a time.Time. A value of
// 0 denotes a session cookie (zero time). Modern Firefox stores expiry in
// milliseconds (13+ digits); older versions used seconds. We disambiguate by
// magnitude: values above ~10^12 are treated as milliseconds.
func firefoxExpiry(v int64) time.Time {
	if v <= 0 {
		return time.Time{}
	}
	if v > 1_000_000_000_000 {
		return time.UnixMilli(v)
	}
	return time.Unix(v, 0)
}

// microTime converts microseconds-since-epoch (used by creationTime and
// lastAccessed) to a time.Time. 0 yields the zero time.
func microTime(v int64) time.Time {
	if v <= 0 {
		return time.Time{}
	}
	return time.UnixMicro(v)
}

// firefoxSameSite maps a moz_cookies.sameSite value to http.SameSite. Firefox
// packs extra flags in the high bits (e.g. 256 has been observed), so only the
// low two bits carry the SameSite value.
func firefoxSameSite(v int64) http.SameSite {
	switch v & 0x03 {
	case 1:
		return http.SameSiteLaxMode
	case 2:
		return http.SameSiteStrictMode
	default:
		return http.SameSiteNoneMode
	}
}
