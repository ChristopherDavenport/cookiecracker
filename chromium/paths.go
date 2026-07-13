package chromium

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// userDataRoots returns the candidate "User Data" directories for this variant,
// most-preferred first. A root contains the profile subdirectories (Default,
// Profile 1, …) and the Local State file.
func (v Variant) userDataRoots() []string {
	var roots []string
	add := func(p string) {
		if p != "" {
			roots = append(roots, p)
		}
	}

	home, _ := os.UserHomeDir()

	switch runtime.GOOS {
	case "darwin":
		add(filepath.Join(home, "Library", "Application Support", filepath.FromSlash(v.macDir)))
	case "windows":
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			add(filepath.Join(local, filepath.FromSlash(v.winDir)))
		}
	default: // linux and other unixes
		config := os.Getenv("XDG_CONFIG_HOME")
		if config == "" {
			config = filepath.Join(home, ".config")
		}
		add(filepath.Join(config, filepath.FromSlash(v.linuxDir)))
		// Snap and flatpak variants (best-effort).
		add(filepath.Join(home, "snap", v.linuxDir, "common", ".config", filepath.FromSlash(v.linuxDir)))
	}

	// Under WSL the Linux-side profile is usually empty; the real profile
	// lives on the Windows filesystem mounted at /mnt/<drive>.
	if isWSL() {
		roots = append(roots, v.wslWindowsRoots()...)
	}

	return roots
}

// hasUserData reports whether root looks like a Chromium User Data dir (it has
// a Local State file or a Default profile directory).
func hasUserData(root string) bool {
	if fileExists(filepath.Join(root, "Local State")) {
		return true
	}
	info, err := os.Stat(filepath.Join(root, "Default"))
	return err == nil && info.IsDir()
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

// wslWindowsRoots scans mounted Windows drives for this variant's per-user
// User Data directory (under %LOCALAPPDATA% = AppData/Local).
func (v Variant) wslWindowsRoots() []string {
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
			root := filepath.Join(usersDir, u.Name(), "AppData", "Local", filepath.FromSlash(v.winDir))
			if hasUserData(root) {
				roots = append(roots, root)
			}
		}
	}
	return roots
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
