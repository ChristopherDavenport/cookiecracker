//go:build linux

package chromium

import (
	"crypto/sha1"

	"github.com/godbus/dbus/v5"
	"golang.org/x/crypto/pbkdf2"
)

// newDecryptor builds the decryptor for a Linux host. If the profile carries a
// Windows OSCrypt key (i.e. it is a Windows profile read via WSL /mnt), we can't
// DPAPI-decrypt here and return a decryptor that reports a clear error.
// Otherwise the password comes from the Secret Service keyring (v11) with a
// fallback to Chromium's hardcoded "peanuts" (v10).
func newDecryptor(v Variant, ls localState) (decryptor, error) {
	if ls.OSCrypt.EncryptedKey != "" {
		return windowsUnavailableDecryptor{}, nil
	}
	pw := linuxPassword(v)
	// Linux uses a single PBKDF2 iteration; key length 16 (AES-128).
	key := pbkdf2.Key([]byte(pw), cryptSalt, 1, 16, sha1.New)
	return cbcDecryptor{key: key}, nil
}

// linuxPassword returns the browser's "Safe Storage" password from the Secret
// Service (GNOME Keyring/KWallet) over D-Bus, falling back to "peanuts" when no
// keyring is available or the item is not found.
func linuxPassword(v Variant) string {
	if pw, ok := secretServicePassword(v.keyringApp); ok && pw != "" {
		return pw
	}
	return "peanuts"
}

// secretServicePassword queries the org.freedesktop.secrets service for the
// item stored by the given Chromium application tag and returns its secret.
func secretServicePassword(app string) (string, bool) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return "", false
	}
	// Do not Close() the shared session bus connection.

	const service = "org.freedesktop.secrets"
	secrets := conn.Object(service, "/org/freedesktop/secrets")

	// Open an unauthenticated (plain) session for retrieving secrets.
	var sessionPath dbus.ObjectPath
	if err := secrets.Call("org.freedesktop.Secret.Service.OpenSession", 0,
		"plain", dbus.MakeVariant("")).Store(new(dbus.Variant), &sessionPath); err != nil {
		return "", false
	}

	attrs := map[string]string{"application": app}
	var unlocked, locked []dbus.ObjectPath
	if err := secrets.Call("org.freedesktop.Secret.Service.SearchItems", 0, attrs).
		Store(&unlocked, &locked); err != nil {
		return "", false
	}
	items := append(unlocked, locked...)
	if len(items) == 0 {
		return "", false
	}

	// Best-effort unlock of any locked items.
	if len(locked) > 0 {
		var unlockedOut []dbus.ObjectPath
		var prompt dbus.ObjectPath
		_ = secrets.Call("org.freedesktop.Secret.Service.Unlock", 0, locked).
			Store(&unlockedOut, &prompt)
	}

	for _, item := range items {
		obj := conn.Object(service, item)
		var secret struct {
			Session     dbus.ObjectPath
			Parameters  []byte
			Value       []byte
			ContentType string
		}
		if err := obj.Call("org.freedesktop.Secret.Item.GetSecret", 0, sessionPath).
			Store(&secret); err != nil {
			continue
		}
		if len(secret.Value) > 0 {
			return string(secret.Value), true
		}
	}
	return "", false
}
