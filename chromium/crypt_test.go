package chromium

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

// peanutsKey derives the Linux no-keyring ("peanuts") AES-128 key.
func peanutsKey() []byte {
	return pbkdf2.Key([]byte("peanuts"), cryptSalt, 1, 16, sha1.New)
}

// encryptV10CBC produces a v10-prefixed cookie value the way Chromium does on
// Linux/macOS: AES-128-CBC, fixed 16-space IV, PKCS#7 padding.
func encryptV10CBC(t *testing.T, key []byte, plaintext string) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	bs := block.BlockSize()
	pad := bs - len(plaintext)%bs
	padded := append([]byte(plaintext), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, cryptIV).CryptBlocks(ct, padded)
	return append([]byte("v10"), ct...)
}

func TestCBCRoundTrip(t *testing.T) {
	key := peanutsKey()
	dec := cbcDecryptor{key: key}
	for _, plain := range []string{"", "hello", "a-longer-cookie-value=123456789"} {
		enc := encryptV10CBC(t, key, plain)
		got, err := dec.decrypt(enc)
		if err != nil {
			t.Fatalf("decrypt(%q): %v", plain, err)
		}
		if string(got) != plain {
			t.Errorf("round-trip: got %q, want %q", got, plain)
		}
	}
}

func TestCBCDecryptorRejectsV20(t *testing.T) {
	dec := cbcDecryptor{key: peanutsKey()}
	_, err := dec.decrypt([]byte("v20abcdef"))
	if !errors.Is(err, ErrAppBound) {
		t.Errorf("v20 should yield ErrAppBound, got %v", err)
	}
}

func TestWindowsUnavailableDecryptor(t *testing.T) {
	dec := windowsUnavailableDecryptor{}
	if _, err := dec.decrypt([]byte("v20xxxxxxxxxx")); !errors.Is(err, ErrAppBound) {
		t.Errorf("v20 -> want ErrAppBound, got %v", err)
	}
	if _, err := dec.decrypt([]byte("v10xxxxxxxxxx")); !errors.Is(err, ErrNeedsWindows) {
		t.Errorf("v10 -> want ErrNeedsWindows, got %v", err)
	}
}

func TestStripPKCS7(t *testing.T) {
	// 3 bytes of padding value 0x03.
	in := append([]byte("hi"), 3, 3, 3)
	out, err := stripPKCS7(in, 16)
	if err != nil || string(out) != "hi" {
		t.Fatalf("stripPKCS7 = %q, %v", out, err)
	}
	if _, err := stripPKCS7([]byte{0}, 16); err == nil {
		t.Error("zero padding byte should be rejected")
	}
	if _, err := stripPKCS7([]byte{0x20}, 16); err == nil {
		t.Error("padding larger than data should be rejected")
	}
}

func TestChromeTime(t *testing.T) {
	if got := chromeTime(0); !got.IsZero() {
		t.Errorf("0 should be zero time, got %v", got)
	}
	// 13300000000000000 µs since 1601 ≈ 2022-03-xx; just assert it round-trips
	// through the offset to a sane Unix time (> year 2000, < year 2100).
	got := chromeTime(13300000000000000)
	if got.Year() < 2000 || got.Year() > 2100 {
		t.Errorf("unexpected converted year: %v", got)
	}
	// Exactly the epoch offset -> Unix 0.
	if got := chromeTime(chromeEpochOffsetMicros); !got.Equal(time.UnixMicro(0)) {
		t.Errorf("epoch offset should map to Unix 0, got %v", got)
	}
}

func TestChromeSameSite(t *testing.T) {
	cases := map[int64]http.SameSite{
		-1: http.SameSiteDefaultMode,
		0:  http.SameSiteNoneMode,
		1:  http.SameSiteLaxMode,
		2:  http.SameSiteStrictMode,
	}
	for in, want := range cases {
		if got := chromeSameSite(in); got != want {
			t.Errorf("chromeSameSite(%d) = %v, want %v", in, got, want)
		}
	}
}

// domainHashed returns sha256(hostKey) ‖ value, the plaintext layout Chromium
// encrypts for cookie schema version 24 and later.
func domainHashed(hostKey, value string) []byte {
	sum := sha256.Sum256([]byte(hostKey))
	return append(sum[:], value...)
}

func TestStripDomainHash(t *testing.T) {
	const host = "example.com"
	prefixed := domainHashed(host, "value")
	otherPrefix := domainHashed("other.example", "value")
	short := []byte("short-value")

	cases := []struct {
		name    string
		plain   []byte
		hostKey string
		version int
		want    []byte
	}{
		{"v23 untouched", prefixed, host, 23, prefixed},
		{"v0 (no meta) untouched", prefixed, host, 0, prefixed},
		{"v24 matching prefix stripped", prefixed, host, 24, []byte("value")},
		{"v25 matching prefix stripped", prefixed, host, 25, []byte("value")},
		{"v24 non-matching prefix untouched", otherPrefix, host, 24, otherPrefix},
		{"v24 shorter than 32 bytes untouched", short, host, 24, short},
		{"v24 exactly the hash yields empty", domainHashed(host, ""), host, 24, []byte{}},
		{"v24 leading-dot host hashed as stored", domainHashed(".google.com", "value"), ".google.com", 24, []byte("value")},
		{"v24 leading dot not normalized away", domainHashed("google.com", "value"), ".google.com", 24, domainHashed("google.com", "value")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := stripDomainHash(tc.plain, tc.hostKey, tc.version)
			if !bytes.Equal(got, tc.want) {
				t.Errorf("stripDomainHash = %q, want %q", got, tc.want)
			}
		})
	}
}
