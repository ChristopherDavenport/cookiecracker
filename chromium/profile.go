package chromium

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Profile is a browser profile inside a Chromium "User Data" directory.
type Profile struct {
	// Name is the profile directory name, e.g. "Default" or "Profile 1".
	Name string
	// Path is the absolute path to the profile directory.
	Path string
	// UserDataDir is the parent User Data directory (holds Local State).
	UserDataDir string
}

// CookieDB returns the path to this profile's cookie database, preferring the
// newer Network/Cookies location and falling back to the legacy Cookies path.
func (p Profile) CookieDB() string {
	networked := filepath.Join(p.Path, "Network", "Cookies")
	if fileExists(networked) {
		return networked
	}
	return filepath.Join(p.Path, "Cookies")
}

// hasCookieDB reports whether the profile has a cookie database at either
// known location.
func (p Profile) hasCookieDB() bool {
	return fileExists(filepath.Join(p.Path, "Network", "Cookies")) ||
		fileExists(filepath.Join(p.Path, "Cookies"))
}

// CookieDBModTime returns the most recent modification time of this profile's
// cookie store, considering the SQLite -wal/-shm sidecars where a running
// browser lands recent writes. It is a proxy for "when was this profile last
// active", used to pick the profile the user is actually browsing in. The bool
// is false when no cookie file can be stat'd.
func (p Profile) CookieDBModTime() (time.Time, bool) {
	db := p.CookieDB()
	var latest time.Time
	found := false
	for _, path := range []string{db, db + "-wal", db + "-shm"} {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if !found || info.ModTime().After(latest) {
			latest = info.ModTime()
			found = true
		}
	}
	return latest, found
}

// localState is the subset of a Chromium Local State file we need.
type localState struct {
	OSCrypt struct {
		EncryptedKey         string `json:"encrypted_key"`
		AppBoundEncryptedKey string `json:"app_bound_encrypted_key"`
	} `json:"os_crypt"`
}

// readLocalState parses <userDataDir>/Local State. A missing file yields a zero
// value and no error (Linux without OS-crypt key still works via peanuts).
func readLocalState(userDataDir string) (localState, error) {
	var ls localState
	b, err := os.ReadFile(filepath.Join(userDataDir, "Local State"))
	if err != nil {
		if os.IsNotExist(err) {
			return ls, nil
		}
		return ls, err
	}
	if err := json.Unmarshal(b, &ls); err != nil {
		return ls, fmt.Errorf("chromium: parse Local State: %w", err)
	}
	return ls, nil
}

// profilesInRoot returns the profiles found in a User Data directory: every
// immediate subdirectory that holds a cookie database.
func profilesInRoot(userDataDir string) ([]Profile, error) {
	entries, err := os.ReadDir(userDataDir)
	if err != nil {
		return nil, err
	}
	var profiles []Profile
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := Profile{
			Name:        e.Name(),
			Path:        filepath.Join(userDataDir, e.Name()),
			UserDataDir: userDataDir,
		}
		if p.hasCookieDB() {
			profiles = append(profiles, p)
		}
	}
	// Deterministic order with "Default" first.
	sort.Slice(profiles, func(i, j int) bool {
		if (profiles[i].Name == "Default") != (profiles[j].Name == "Default") {
			return profiles[i].Name == "Default"
		}
		return profiles[i].Name < profiles[j].Name
	})
	return profiles, nil
}

// rankByRecency returns a copy of profiles ordered by most-recent cookie
// activity first (see CookieDBModTime). Profiles whose modification time can't
// be determined sort last, keeping their input (Default-first) order. The sort
// is stable, so profiles with equal times also keep their input order — which
// means an empty/undatable set falls back to the Default-first ordering
// profilesInRoot produced.
func rankByRecency(profiles []Profile) []Profile {
	out := make([]Profile, len(profiles))
	copy(out, profiles)

	mod := make(map[string]time.Time, len(out))
	dated := make(map[string]bool, len(out))
	for _, p := range out {
		t, ok := p.CookieDBModTime()
		mod[p.Path] = t
		dated[p.Path] = ok
	}

	sort.SliceStable(out, func(i, j int) bool {
		pi, pj := out[i].Path, out[j].Path
		if dated[pi] != dated[pj] {
			return dated[pi] // datable profiles before undatable ones
		}
		if dated[pi] && !mod[pi].Equal(mod[pj]) {
			return mod[pi].After(mod[pj]) // most recent first
		}
		return false // equal/undatable: preserve input order (stable)
	})
	return out
}
