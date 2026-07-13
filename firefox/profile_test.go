package firefox

import (
	"path/filepath"
	"testing"
)

func TestProfilesFromTestdata(t *testing.T) {
	root, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatal(err)
	}

	profiles, err := profilesInRoot(root)
	if err != nil {
		t.Fatalf("profilesInRoot: %v", err)
	}
	if len(profiles) != 2 {
		t.Fatalf("expected 2 profiles, got %d: %+v", len(profiles), profiles)
	}

	byName := map[string]Profile{}
	for _, p := range profiles {
		byName[p.Name] = p
	}

	// The [Install] section's Default points at default-release, which must
	// win over the legacy [Profile1] Default=1 on the "default" profile.
	rel, ok := byName["default-release"]
	if !ok {
		t.Fatal("missing default-release profile")
	}
	if !rel.IsDefault {
		t.Errorf("default-release should be the install default")
	}
	if def := byName["default"]; def.IsDefault {
		t.Errorf("legacy default profile should not win over install default")
	}

	wantPath := filepath.Join(root, "Profiles", "aaaaaaaa.default-release")
	if rel.Path != wantPath {
		t.Errorf("path = %q, want %q", rel.Path, wantPath)
	}
}
