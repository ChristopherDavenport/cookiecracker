//go:build windows

package chromium

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// newDecryptor builds the decryptor for Windows. The AES-256 key lives in
// Local State as os_crypt.encrypted_key: base64, prefixed with "DPAPI", and
// DPAPI-protected under the user's credentials. We unprotect it in-process and
// use it for AES-256-GCM (v10). App-Bound (v20) cookies are not handled here.
func newDecryptor(v Variant, ls localState) (decryptor, error) {
	if ls.OSCrypt.EncryptedKey == "" {
		return nil, fmt.Errorf("chromium: Local State has no os_crypt.encrypted_key")
	}
	key, err := dpapiCookieKey(ls.OSCrypt.EncryptedKey)
	if err != nil {
		return nil, err
	}
	return gcmDecryptor{key: key}, nil
}

// dpapiCookieKey base64-decodes the stored key, strips the "DPAPI" marker, and
// DPAPI-unprotects it to recover the raw AES-256 key.
func dpapiCookieKey(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("chromium: decode encrypted_key: %w", err)
	}
	if !strings.HasPrefix(string(raw), "DPAPI") {
		return nil, fmt.Errorf("chromium: encrypted_key missing DPAPI prefix")
	}
	return dpapiUnprotect(raw[len("DPAPI"):])
}

// dpapiUnprotect wraps CryptUnprotectData.
func dpapiUnprotect(data []byte) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, fmt.Errorf("chromium: CryptUnprotectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

// gcmDecryptor decrypts v10 cookies on Windows: AES-256-GCM with a 12-byte
// nonce, over the "v10" + nonce + ciphertext + 16-byte tag layout.
type gcmDecryptor struct{ key []byte }

func (d gcmDecryptor) decrypt(enc []byte) ([]byte, error) {
	if len(enc) >= 3 && string(enc[:3]) == prefixV20 {
		return nil, ErrAppBound
	}
	if len(enc) < 3+12+16 {
		return nil, fmt.Errorf("chromium: GCM ciphertext too short")
	}
	nonce := enc[3:15]
	ct := enc[15:]
	block, err := aes.NewCipher(d.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, nil)
}
