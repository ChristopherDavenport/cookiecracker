package chromium

import (
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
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
	// Decrypt with the known test key instead of the OS credential store, so
	// the test is hermetic on machines that have a real "Chrome Safe Storage"
	// keychain entry.
	ff.dec = cbcDecryptor{key: key}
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

// addLegacyProfile creates a second profile with a legacy (non-Network)
// Cookies DB inside userData and returns its cookie-DB path.
func addLegacyProfile(t *testing.T, userData, name string) string {
	t.Helper()
	dir := filepath.Join(userData, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "Cookies")
	if err := os.WriteFile(db, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return db
}

func setModTime(t *testing.T, path string, when time.Time) {
	t.Helper()
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func TestNewSelectsMostRecentProfile(t *testing.T) {
	userData := makeUserData(t, peanutsKey()) // Default profile, Network/Cookies
	defaultDB := filepath.Join(userData, "Default", "Network", "Cookies")
	profile3DB := addLegacyProfile(t, userData, "Profile 3")

	old := time.Now().Add(-72 * time.Hour)
	recent := time.Now().Add(-1 * time.Hour)

	// Default stale, Profile 3 fresh -> New picks Profile 3.
	setModTime(t, defaultDB, old)
	setModTime(t, profile3DB, recent)
	ext, err := New(Chrome, WithRoot(userData))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if ext.Profile().Name != "Profile 3" {
		t.Errorf("expected most-recent Profile 3, got %q", ext.Profile().Name)
	}

	// Flip: Default fresh, Profile 3 stale -> New picks Default.
	setModTime(t, defaultDB, recent)
	setModTime(t, profile3DB, old)
	ext, err = New(Chrome, WithRoot(userData))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if ext.Profile().Name != "Default" {
		t.Errorf("expected most-recent Default, got %q", ext.Profile().Name)
	}

	// Explicit WithProfile always wins regardless of recency.
	ext, err = New(Chrome, WithRoot(userData), WithProfile("Profile 3"))
	if err != nil {
		t.Fatalf("New with profile: %v", err)
	}
	if ext.Profile().Name != "Profile 3" {
		t.Errorf("WithProfile ignored: got %q", ext.Profile().Name)
	}
}

func TestProfilesOrderedByRecency(t *testing.T) {
	userData := makeUserData(t, peanutsKey())
	defaultDB := filepath.Join(userData, "Default", "Network", "Cookies")
	profile3DB := addLegacyProfile(t, userData, "Profile 3")

	setModTime(t, defaultDB, time.Now().Add(-72*time.Hour))
	setModTime(t, profile3DB, time.Now().Add(-1*time.Hour))

	profiles, err := Profiles(Chrome, WithRoot(userData))
	if err != nil {
		t.Fatalf("Profiles: %v", err)
	}
	if len(profiles) != 2 {
		t.Fatalf("expected 2 profiles, got %d: %+v", len(profiles), profiles)
	}
	if profiles[0].Name != "Profile 3" {
		t.Errorf("most-recent profile should sort first, got %q", profiles[0].Name)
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

// makeVersionedCookieDB builds a Network/Cookies DB inside a fresh User Data
// dir whose meta table records the given schema version, holding one
// v10-encrypted row per entry of plaintexts (keyed by cookie name). It returns
// the User Data dir.
func makeVersionedCookieDB(t *testing.T, key []byte, metaVersion int, hostKey string, plaintexts map[string][]byte) string {
	t.Helper()
	userData := t.TempDir()
	netDir := filepath.Join(userData, "Default", "Network")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(netDir, "Cookies"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(chromiumSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)`); err != nil {
		t.Fatal(err)
	}
	ver := strconv.Itoa(metaVersion)
	if _, err := db.Exec(`INSERT INTO meta(key, value) VALUES ('version', ?), ('last_compatible_version', ?)`, ver, ver); err != nil {
		t.Fatal(err)
	}
	expires := unixToChrome(time.Now().Add(24 * time.Hour))
	created := unixToChrome(time.Now().Add(-time.Hour))
	for name, plain := range plaintexts {
		if _, err := db.Exec(`INSERT INTO cookies
			(creation_utc, host_key, name, value, encrypted_value, path,
			 expires_utc, is_secure, is_httponly, samesite, last_access_utc)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			created, hostKey, name, "", encryptV10CBC(t, key, string(plain)), "/",
			expires, 1, 1, -1, created); err != nil {
			t.Fatal(err)
		}
	}
	return userData
}

func TestReadCookiesMetaVersionDomainHash(t *testing.T) {
	const host = ".google.com"
	key := peanutsKey()

	cases := []struct {
		name       string
		version    int
		plaintexts map[string][]byte
	}{
		{
			name:    "v24 prefixed",
			version: 24,
			plaintexts: map[string][]byte{
				"prefixed": domainHashed(host, "value"),
				// A row written before the migration has no prefix and must be
				// returned unchanged.
				"legacy": []byte("value"),
			},
		},
		{
			name:       "v23 unprefixed",
			version:    23,
			plaintexts: map[string][]byte{"plain": []byte("value")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			userData := makeVersionedCookieDB(t, key, tc.version, host, tc.plaintexts)
			ext, err := New(Chrome, WithRoot(userData))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ext.dec = cbcDecryptor{key: key}
			cookies, err := ext.Cookies()
			if err != nil {
				t.Fatalf("Cookies: %v", err)
			}
			if len(cookies) != len(tc.plaintexts) {
				t.Fatalf("got %d cookies, want %d", len(cookies), len(tc.plaintexts))
			}
			for _, c := range cookies {
				if c.Value != "value" {
					t.Errorf("cookie %s: Value = %q, want %q", c.Name, c.Value, "value")
				}
			}
		})
	}
}

func TestReadMetaVersion(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := readMetaVersion(db); got != 0 {
		t.Errorf("no meta table: got %d, want 0", got)
	}
	if _, err := db.Exec(`CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)`); err != nil {
		t.Fatal(err)
	}
	if got := readMetaVersion(db); got != 0 {
		t.Errorf("no version row: got %d, want 0", got)
	}
	if _, err := db.Exec(`INSERT INTO meta(key, value) VALUES ('version', '24')`); err != nil {
		t.Fatal(err)
	}
	if got := readMetaVersion(db); got != 24 {
		t.Errorf("version row: got %d, want 24", got)
	}
}
