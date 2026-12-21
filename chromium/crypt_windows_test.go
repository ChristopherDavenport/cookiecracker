//go:build windows

package chromium

import (
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

// encryptV10GCM produces a v10-prefixed cookie value the way Chromium does on
// Windows: "v10" + 12-byte nonce + AES-256-GCM ciphertext and tag.
func encryptV10GCM(t *testing.T, key, nonce, plaintext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte("v10"), nonce...)
	return gcm.Seal(out, nonce, plaintext, nil)
}

func TestGCMDomainHashPrefix(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	nonce := make([]byte, 12)
	const host = ".google.com"
	enc := encryptV10GCM(t, key, nonce, domainHashed(host, "value"))

	got, err := decryptValue(enc, "", host, 24, gcmDecryptor{key: key})
	if err != nil {
		t.Fatalf("decryptValue: %v", err)
	}
	if got != "value" {
		t.Errorf("v24 GCM value = %q, want %q", got, "value")
	}

	plainEnc := encryptV10GCM(t, key, nonce, []byte("value"))
	got, err = decryptValue(plainEnc, "", host, 23, gcmDecryptor{key: key})
	if err != nil {
		t.Fatalf("decryptValue: %v", err)
	}
	if got != "value" {
		t.Errorf("v23 GCM value = %q, want %q", got, "value")
	}
}
