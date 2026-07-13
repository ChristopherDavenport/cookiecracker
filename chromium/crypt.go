package chromium

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
)

// Cookie-value encryption prefixes used by Chromium's OSCrypt.
const (
	prefixV10 = "v10" // Linux peanuts / macOS Keychain / Windows DPAPI (AES-GCM)
	prefixV11 = "v11" // Linux Secret Service keyring
	prefixV20 = "v20" // Windows App-Bound Encryption (not yet supported)
)

// Sentinel errors returned when a cookie cannot be decrypted on this platform.
var (
	// ErrAppBound indicates a v20 App-Bound-Encrypted cookie (modern Windows
	// Chrome 127+). Decrypting it requires the Chrome Elevation COM service on
	// Windows; see the package docs. This is a deferred feature.
	ErrAppBound = errors.New("chromium: cookie uses App-Bound Encryption (v20); a Windows-side helper is required (not yet supported)")

	// ErrNeedsWindows indicates a Windows-encrypted (DPAPI) cookie being read
	// from a non-Windows host (e.g. a Windows profile accessed from WSL).
	// Decryption must run on Windows.
	ErrNeedsWindows = errors.New("chromium: cookie is DPAPI-encrypted and can only be decrypted on Windows")
)

// decryptor turns an encrypted_value blob into plaintext.
type decryptor interface {
	decrypt(enc []byte) ([]byte, error)
}

// salt and iv are Chromium's fixed OSCrypt parameters for the CBC scheme.
var (
	cryptSalt = []byte("saltysalt")
	cryptIV   = bytes.Repeat([]byte{' '}, 16)
)

// cbcDecryptor decrypts v10/v11 cookies on Linux and macOS: AES-128-CBC with a
// 16-byte PBKDF2-derived key, a fixed 16-space IV, and PKCS#7 padding. The key
// derivation (iteration count, password source) differs per OS and is done by
// the platform-specific newDecryptor.
type cbcDecryptor struct{ key []byte }

func (d cbcDecryptor) decrypt(enc []byte) ([]byte, error) {
	if len(enc) < 3 {
		return nil, fmt.Errorf("chromium: encrypted value too short")
	}
	if string(enc[:3]) == prefixV20 {
		return nil, ErrAppBound
	}
	body := enc[3:] // strip v10/v11 prefix
	block, err := aes.NewCipher(d.key)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body)%block.BlockSize() != 0 {
		return nil, fmt.Errorf("chromium: ciphertext not a multiple of block size")
	}
	out := make([]byte, len(body))
	cipher.NewCBCDecrypter(block, cryptIV).CryptBlocks(out, body)
	return stripPKCS7(out, block.BlockSize())
}

// stripPKCS7 removes PKCS#7 padding.
func stripPKCS7(b []byte, blockSize int) ([]byte, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("chromium: empty plaintext")
	}
	pad := int(b[len(b)-1])
	if pad == 0 || pad > blockSize || pad > len(b) {
		return nil, fmt.Errorf("chromium: invalid PKCS7 padding")
	}
	return b[:len(b)-pad], nil
}

// windowsUnavailableDecryptor is used when a Windows (DPAPI/ABE) profile is read
// from a non-Windows host: it reports a clear, actionable error per scheme.
type windowsUnavailableDecryptor struct{}

func (windowsUnavailableDecryptor) decrypt(enc []byte) ([]byte, error) {
	if len(enc) >= 3 && string(enc[:3]) == prefixV20 {
		return nil, ErrAppBound
	}
	return nil, ErrNeedsWindows
}
