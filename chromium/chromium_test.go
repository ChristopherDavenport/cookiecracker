package chromium

import (
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ChristopherDavenport/cookiecracker"

	_ "modernc.org/sqlite"
)

const chromiumSchema = `
CREATE TABLE cookies(
	creation_utc INTEGER NOT NULL,
	host_key TEXT NOT NULL,
	name TEXT NOT NULL,
	value TEXT NOT NULL,
	encrypted_value BLOB NOT NULL,
	path TEXT NOT NULL,
	expires_utc INTEGER NOT NULL,
	is_secure INTEGER NOT NULL,
	is_httponly INTEGER NOT NULL,
	samesite INTEGER NOT NULL,
	last_access_utc INTEGER NOT NULL
);`

// unixToChrome converts a Unix time to Chromium's µs-since-1601 timestamp.
func unixToChrome(t time.Time) int64 {
	return t.UnixMicro() + chromeEpochOffsetMicros
}

// makeUserData builds a Chromium User Data dir with a Default profile whose
// Network/Cookies DB holds v10-encrypted rows (peanuts key). Returns the User
// Data dir path.
func makeUserData(t *testing.T, key []byte) string {
	t.Helper()
	userData := t.TempDir()
	netDir := filepath.Join(userData, "Default", "Network")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(netDir, "Cookies")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(chromiumSchema); err != nil {
		t.Fatal(err)
	}

	expires := unixToChrome(time.Now().Add(24 * time.Hour))
	created := unixToChrome(time.Now().Add(-24 * time.Hour))
	ins := `INSERT INTO cookies
		(creation_utc, host_key, name, value, encrypted_value, path,
		 expires_utc, is_secure, is_httponly, samesite, last_access_utc)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`

	type row struct {
		host, name, plain, path string
		enc                     []byte
		secure, httpOnly        int
		samesite                int
	}
	rows := []row{
		{host: ".example.com", name: "sid", path: "/", enc: encryptV10CBC(t, key, "secret"), secure: 1, httpOnly: 1, samesite: 2},
		{host: "example.com", name: "host", path: "/", enc: encryptV10CBC(t, key, "hostval"), secure: 0, httpOnly: 0, samesite: 0},
		{host: ".example.com", name: "deep", path: "/admin", enc: encryptV10CBC(t, key, "d"), secure: 1, samesite: 1},
		// Plaintext fallback: no encrypted_value, value present.
		{host: ".example.com", name: "plain", path: "/", plain: "pv", enc: []byte{}, samesite: -1},
	}
	for _, r := range rows {
		if _, err := db.Exec(ins, created, r.host, r.name, r.plain, r.enc, r.path,
			expires, r.secure, r.httpOnly, r.samesite, created); err != nil {
			t.Fatal(err)
		}
	}
	return userData
}

func TestReadCookiesRoundTrip(t *testing.T) {
	key := peanutsKey()
	userData := makeUserData(t, key)
	dbPath := filepath.Join(userData, "Default", "Network", "Cookies")

	cookies, err := readCookies(dbPath, cbcDecryptor{key: key})
	if err != nil {
		t.Fatalf("readCookies: %v", err)
	}
	if len(cookies) != 4 {
		t.Fatalf("expected 4 cookies, got %d", len(cookies))
	}

	by := map[string]cookiecracker.Cookie{}
	for _, c := range cookies {
		by[c.Name] = c
	}
	if by["sid"].Value != "secret" {
		t.Errorf("sid decrypted = %q, want secret", by["sid"].Value)
	}
	if !by["sid"].Secure || !by["sid"].HTTPOnly {
		t.Errorf("sid flags wrong: %+v", by["sid"])
	}
	if by["sid"].HostOnly {
		t.Errorf("sid (.example.com) should not be host-only")
	}
	if !by["host"].HostOnly {
		t.Errorf("host (example.com) should be host-only")
	}
	if by["plain"].Value != "pv" {
		t.Errorf("plaintext fallback = %q, want pv", by["plain"].Value)
	}
	if by["sid"].Expires.IsZero() || !by["sid"].Expires.After(time.Now()) {
		t.Errorf("sid should have a future expiry, got %v", by["sid"].Expires)
	}
}

func TestExtractorEndToEnd(t *testing.T) {
	key := peanutsKey()
	userData := makeUserData(t, key)

	ff, err := New(Chrome, WithRoot(userData))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if ff.Profile().Name != "Default" {
		t.Errorf("expected Default profile, got %q", ff.Profile().Name)
	}

	got, err := ff.CookiesForURL(mustURL(t, "https://www.example.com/"))
	if err != nil {
		t.Fatalf("CookiesForURL: %v", err)
	}
	names := map[string]bool{}
	for _, c := range got {
		names[c.Name] = true
	}
	// Domain cookies apply to www.example.com/; host-only "host" (example.com)
	// and /admin-scoped "deep" do not.
	if !names["sid"] || !names["plain"] {
		t.Errorf("expected sid+plain for www.example.com/, got %v", names)
	}
	if names["host"] {
		t.Errorf("host-only cookie should not match www subdomain")
	}
	if names["deep"] {
		t.Errorf("/admin cookie should not match /")
	}
}

func TestProfileDiscovery(t *testing.T) {
	userData := makeUserData(t, peanutsKey())
	// Add a second profile with a legacy (non-Network) Cookies DB location.
	p1 := filepath.Join(userData, "Profile 1")
	if err := os.MkdirAll(p1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p1, "Cookies"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	profiles, err := profilesInRoot(userData)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 2 {
		t.Fatalf("expected 2 profiles, got %d: %+v", len(profiles), profiles)
	}
	if profiles[0].Name != "Default" {
		t.Errorf("Default should sort first, got %q", profiles[0].Name)
	}
	// Default uses the Network/Cookies path; Profile 1 the legacy one.
	if filepath.Base(filepath.Dir(profiles[0].CookieDB())) != "Network" {
		t.Errorf("Default CookieDB should be under Network/, got %s", profiles[0].CookieDB())
	}
	if profiles[1].CookieDB() != filepath.Join(p1, "Cookies") {
		t.Errorf("Profile 1 CookieDB = %s", profiles[1].CookieDB())
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
