package chromium

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
