//go:build darwin

package chromium

import (
	"crypto/sha1"
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

// newDecryptor builds the decryptor for macOS. The "Safe Storage" password is
// read from the login Keychain via the `security` CLI (always present on
// macOS), then stretched with PBKDF2 (1003 iterations, 16-byte AES-128 key).
func newDecryptor(v Variant, ls localState) (decryptor, error) {
	if ls.OSCrypt.EncryptedKey != "" {
		return windowsUnavailableDecryptor{}, nil
	}
	pw, err := keychainPassword(v.safeStorageLabel)
	if err != nil {
		return nil, err
	}
	key := pbkdf2.Key([]byte(pw), cryptSalt, 1003, 16, sha1.New)
	return cbcDecryptor{key: key}, nil
}

// keychainPassword returns the generic-password secret stored under the given
// service label (e.g. "Chrome Safe Storage") in the login Keychain. This may
// prompt the user to allow access.
func keychainPassword(service string) (string, error) {
	out, err := exec.Command("security", "find-generic-password",
		"-w", "-s", service).Output()
	if err != nil {
		return "", fmt.Errorf("chromium: read %q from Keychain: %w", service, err)
	}
	return strings.TrimRight(string(out), "\n"), nil
}
