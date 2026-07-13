//go:build !linux && !darwin && !windows

package chromium

import "fmt"

// newDecryptor is a stub for platforms without a supported credential store.
func newDecryptor(v Variant, ls localState) (decryptor, error) {
	return nil, fmt.Errorf("chromium: cookie decryption is not supported on this platform")
}
