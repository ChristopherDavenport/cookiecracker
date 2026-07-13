package firefox

import (
	"database/sql"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/ChristopherDavenport/cookiecracker/internal/browserdb"

	_ "modernc.org/sqlite"
)

const createSchema = `
CREATE TABLE moz_cookies (
	id INTEGER PRIMARY KEY,
	originAttributes TEXT NOT NULL DEFAULT '',
	name TEXT, value TEXT, host TEXT, path TEXT,
	expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER,
	isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0,
	sameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0,
	isPartitionedAttributeSet INTEGER DEFAULT 0, updateTime INTEGER
);`

// makeTestDB writes a cookies.sqlite in dir with a representative set of rows.
func makeTestDB(t *testing.T, dir string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "cookies.sqlite")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(createSchema); err != nil {
		t.Fatal(err)
	}

	// microseconds and milliseconds like real Firefox
	created := time.Unix(1_742_431_311, 0).UnixMicro()
	accessed := time.Unix(1_742_431_400, 0).UnixMicro()
	expiryMs := time.Unix(1_818_249_450, 0).UnixMilli()

	insert := `INSERT INTO moz_cookies
		(name, value, host, path, expiry, lastAccessed, creationTime,
		 isSecure, isHttpOnly, sameSite, originAttributes)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`

	rows := []struct {
		name, value, host, path, oa string
		expiry                      int64
		secure, httpOnly, sameSite  int
	}{
		{"sid", "secret", ".example.com", "/", "", expiryMs, 1, 1, 256},  // 256 -> None
		{"pref", "dark", "example.com", "/", "", expiryMs, 0, 0, 1},      // host-only, Lax
		{"scoped", "x", ".example.com", "/admin", "", expiryMs, 1, 0, 2}, // Strict
		{"session", "s", ".example.com", "/", "", 0, 0, 0, 0},            // expiry 0 -> session
		{"container", "c", ".example.com", "/", "^userContextId=2", expiryMs, 1, 0, 0},
	}
	for _, r := range rows {
		if _, err := db.Exec(insert, r.name, r.value, r.host, r.path, r.expiry,
			accessed, created, r.secure, r.httpOnly, r.sameSite, r.oa); err != nil {
			t.Fatal(err)
		}
	}
	return dbPath
}

func TestQueryCookiesMapping(t *testing.T) {
	dir := t.TempDir()
	makeTestDB(t, dir)

	db, cleanup, err := browserdb.Open(filepath.Join(dir, "cookies.sqlite"))
	if err != nil {
		t.Fatalf("browserdb.Open: %v", err)
	}
	defer cleanup()

	cookies, err := queryCookies(db)
	if err != nil {
		t.Fatalf("queryCookies: %v", err)
	}
	if len(cookies) != 5 {
		t.Fatalf("expected 5 cookies, got %d", len(cookies))
	}

	by := map[string]int{}
	for i, c := range cookies {
		by[c.Name] = i
	}

	sid := cookies[by["sid"]]
	if !sid.Secure || !sid.HTTPOnly {
		t.Errorf("sid should be Secure+HTTPOnly: %+v", sid)
	}
	if sid.SameSite != http.SameSiteNoneMode {
		t.Errorf("sid sameSite 256 should mask to None, got %v", sid.SameSite)
	}
	if sid.HostOnly {
		t.Errorf("sid (.example.com) should not be host-only")
	}
	if sid.Expires.IsZero() {
		t.Errorf("sid should have a persistent expiry")
	}
	if sid.Created.IsZero() || sid.Accessed.IsZero() {
		t.Errorf("sid should have created/accessed times")
	}

	pref := cookies[by["pref"]]
	if !pref.HostOnly {
		t.Errorf("pref (example.com) should be host-only")
	}
	if pref.SameSite != http.SameSiteLaxMode {
		t.Errorf("pref sameSite should be Lax, got %v", pref.SameSite)
	}

	if cookies[by["scoped"]].SameSite != http.SameSiteStrictMode {
		t.Errorf("scoped sameSite should be Strict")
	}
	if !cookies[by["session"]].Expires.IsZero() {
		t.Errorf("session cookie (expiry 0) should have zero Expires")
	}
	if cookies[by["container"]].OriginAttributes != "^userContextId=2" {
		t.Errorf("container originAttributes not preserved")
	}
}

func TestFirefoxCookiesForURL(t *testing.T) {
	dir := t.TempDir()
	makeTestDB(t, dir)

	ff := FromProfile(Profile{Name: "test", Path: dir})

	got, err := ff.CookiesForURL(mustURL(t, "https://www.example.com/"))
	if err != nil {
		t.Fatalf("CookiesForURL: %v", err)
	}
	names := map[string]bool{}
	for _, c := range got {
		names[c.Name] = true
	}
	// Domain cookies + session apply; host-only "pref" (example.com) does
	// not match www; "scoped" (/admin) does not match "/".
	if !names["sid"] || !names["session"] || !names["container"] {
		t.Errorf("expected sid/session/container for www.example.com/, got %v", names)
	}
	if names["pref"] {
		t.Errorf("host-only pref should not match www.example.com")
	}
	if names["scoped"] {
		t.Errorf("/admin cookie should not match /")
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
