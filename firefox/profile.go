package firefox

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Profile is a Firefox profile discovered under a Firefox root.
type Profile struct {
	// Name is the human-readable profile name from profiles.ini.
	Name string
	// Path is the absolute path to the profile directory.
	Path string
	// IsDefault reports whether this is the installation's default profile.
	IsDefault bool
}

// CookieDB returns the path to the profile's cookies.sqlite.
func (p Profile) CookieDB() string {
	return filepath.Join(p.Path, "cookies.sqlite")
}

// iniSection is a parsed [Header] block from an ini file.
type iniSection struct {
	name string
	keys map[string]string
}

// parseINI parses the minimal ini dialect used by Firefox's profiles.ini:
// [Section] headers and key=value lines, "#" / ";" comments. Values are not
// unescaped (the format does not use escapes). Section order is preserved.
func parseINI(r *bufio.Scanner) []iniSection {
	var sections []iniSection
	var cur *iniSection
	for r.Scan() {
		line := strings.TrimSpace(r.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sections = append(sections, iniSection{
				name: line[1 : len(line)-1],
				keys: map[string]string{},
			})
			cur = &sections[len(sections)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if eq := strings.IndexByte(line, '='); eq >= 0 {
			key := strings.TrimSpace(line[:eq])
			val := strings.TrimSpace(line[eq+1:])
			cur.keys[key] = val
		}
	}
	return sections
}

// profilesInRoot parses <root>/profiles.ini and returns the profiles it
// declares, with IsDefault resolved.
func profilesInRoot(root string) ([]Profile, error) {
	f, err := os.Open(filepath.Join(root, "profiles.ini"))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sections := parseINI(bufio.NewScanner(f))

	// Resolve the default profile path. Firefox 67+ tracks the default per
	// installation in an [InstallXXXX] section whose Default= points at the
	// profile's relative path; older versions mark a [ProfileN] with
	// Default=1. Prefer the install default.
	defaultPath := ""
	for _, s := range sections {
		if strings.HasPrefix(s.name, "Install") {
			if d := s.keys["Default"]; d != "" {
				defaultPath = filepath.ToSlash(d)
				break
			}
		}
	}

	var profiles []Profile
	for _, s := range sections {
		if !strings.HasPrefix(s.name, "Profile") {
			continue
		}
		rel := s.keys["Path"]
		if rel == "" {
			continue
		}
		var abs string
		if s.keys["IsRelative"] == "0" || filepath.IsAbs(rel) {
			abs = rel
		} else {
			abs = filepath.Join(root, filepath.FromSlash(rel))
		}
		p := Profile{
			Name: s.keys["Name"],
			Path: abs,
		}
		if defaultPath != "" {
			p.IsDefault = filepath.ToSlash(rel) == defaultPath
		} else if s.keys["Default"] == "1" {
			p.IsDefault = true
		}
		profiles = append(profiles, p)
	}
	return profiles, nil
}

// Profiles returns all Firefox profiles found under opts' root (explicit
// override, environment, or auto-detected roots).
func Profiles(opts ...Option) ([]Profile, error) {
	cfg := buildConfig(opts)

	roots := cfg.roots()
	if len(roots) == 0 {
		return nil, fmt.Errorf("firefox: no Firefox installation found")
	}

	var all []Profile
	var firstErr error
	for _, root := range roots {
		ps, err := profilesInRoot(root)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		all = append(all, ps...)
	}
	if len(all) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("firefox: no profiles found")
	}
	return all, nil
}

// DefaultProfile returns the installation's default profile, preferring one
// whose cookies.sqlite exists. If no profile is flagged as default, the first
// profile that has a cookies.sqlite is returned.
func DefaultProfile(opts ...Option) (Profile, error) {
	profiles, err := Profiles(opts...)
	if err != nil {
		return Profile{}, err
	}

	var fallback *Profile
	for i := range profiles {
		p := profiles[i]
		hasDB := fileExists(p.CookieDB())
		if p.IsDefault && hasDB {
			return p, nil
		}
		if hasDB && fallback == nil {
			fallback = &profiles[i]
		}
	}
	// A default flagged but without a DB (e.g. never opened) still beats
	// nothing; otherwise use the first profile with a DB.
	if fallback != nil {
		return *fallback, nil
	}
	for _, p := range profiles {
		if p.IsDefault {
			return p, nil
		}
	}
	return profiles[0], nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
