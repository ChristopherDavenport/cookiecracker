package firefox

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// candidateRoots returns the Firefox root directories to search, most-preferred
// first. A root is the directory that contains profiles.ini and a Profiles
// subdirectory. An explicit override (via WithRoot or the environment) short
// circuits discovery and is handled by the caller.
func candidateRoots() []string {
	var roots []string
	add := func(p string) {
		if p != "" {
			roots = append(roots, p)
		}
	}

	home, _ := os.UserHomeDir()

	switch runtime.GOOS {
	case "darwin":
		add(filepath.Join(home, "Library", "Application Support", "Firefox"))
	case "windows":
		if appdata := os.Getenv("APPDATA"); appdata != "" {
			add(filepath.Join(appdata, "Mozilla", "Firefox"))
		}
	default: // linux and other unixes
		add(filepath.Join(home, ".mozilla", "firefox"))
		add(filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox"))
		add(filepath.Join(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"))
	}

	// Under WSL the Linux-side profile is usually empty and the real profile
	// lives on the Windows filesystem mounted at /mnt/<drive>. Scan for it.
	if isWSL() {
		roots = append(roots, wslWindowsRoots()...)
	}

	return roots
}

// hasProfiles reports whether root looks like a Firefox root (contains a
// profiles.ini).
func hasProfiles(root string) bool {
	_, err := os.Stat(filepath.Join(root, "profiles.ini"))
	return err == nil
}

func isWSL() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	b, err := os.ReadFile("/proc/version")
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(b)), "microsoft")
}

// wslWindowsRoots scans mounted Windows drives for per-user Firefox roots.
func wslWindowsRoots() []string {
	var roots []string
	drives, err := os.ReadDir("/mnt")
	if err != nil {
		return roots
	}
	for _, drive := range drives {
		if !drive.IsDir() || len(drive.Name()) != 1 {
			continue
		}
		usersDir := filepath.Join("/mnt", drive.Name(), "Users")
		users, err := os.ReadDir(usersDir)
		if err != nil {
			continue
		}
		for _, u := range users {
			if !u.IsDir() {
				continue
			}
			root := filepath.Join(usersDir, u.Name(), "AppData", "Roaming", "Mozilla", "Firefox")
			if hasProfiles(root) {
				roots = append(roots, root)
			}
		}
	}
	return roots
}
