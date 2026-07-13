package chromium

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ChristopherDavenport/cookiecracker"
	"github.com/ChristopherDavenport/cookiecracker/internal/browserdb"
)

// chromeEpochOffsetMicros is the number of microseconds between the Chromium
// epoch (1601-01-01 UTC) and the Unix epoch (1970-01-01 UTC).
const chromeEpochOffsetMicros = 11644473600 * 1_000_000

// chromeTime converts a Chromium timestamp (microseconds since 1601-01-01) to a
// time.Time. 0 yields the zero time (session cookie / never-accessed).
func chromeTime(v int64) time.Time {
	if v <= 0 {
		return time.Time{}
	}
	return time.UnixMicro(v - chromeEpochOffsetMicros)
}

// chromeSameSite maps a Chromium samesite value (-1 unspecified, 0 None, 1 Lax,
// 2 Strict) to http.SameSite.
func chromeSameSite(v int64) http.SameSite {
	switch v {
	case 0:
		return http.SameSiteNoneMode
	case 1:
		return http.SameSiteLaxMode
	case 2:
		return http.SameSiteStrictMode
	default:
		return http.SameSiteDefaultMode
	}
}

const selectCookies = `
SELECT host_key, name, value, encrypted_value, path, expires_utc,
       is_secure, is_httponly, samesite, creation_utc, last_access_utc
FROM cookies`

// readCookies opens the profile's cookie DB, decrypts each value with dec, and
// maps rows to cookiecracker.Cookie. Cookies that fail to decrypt are skipped;
// if every cookie failed and at least one failure occurred, the first decrypt
// error is returned so callers see (for example) the App-Bound message.
func readCookies(dbPath string, dec decryptor) ([]cookiecracker.Cookie, error) {
	db, cleanup, err := browserdb.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	rows, err := db.Query(selectCookies)
	if err != nil {
		return nil, fmt.Errorf("chromium: query cookies: %w", err)
	}
	defer rows.Close()

	var (
		cookies     []cookiecracker.Cookie
		firstDecErr error
		decFailures int
		total       int
	)
	for rows.Next() {
		var (
			hostKey, name, path                        sql.NullString
			value                                      sql.NullString
			encrypted                                  []byte
			expiresUTC, isSecure, isHTTPOnly, sameSite sql.NullInt64
			creationUTC, lastAccessUTC                 sql.NullInt64
		)
		if err := rows.Scan(&hostKey, &name, &value, &encrypted, &path, &expiresUTC,
			&isSecure, &isHTTPOnly, &sameSite, &creationUTC, &lastAccessUTC); err != nil {
			return nil, fmt.Errorf("chromium: scan cookie: %w", err)
		}
		total++

		plain, err := decryptValue(encrypted, value.String, dec)
		if err != nil {
			decFailures++
			if firstDecErr == nil {
				firstDecErr = err
			}
			continue
		}

		host := strings.ToLower(hostKey.String)
		cookies = append(cookies, cookiecracker.Cookie{
			Name:     name.String,
			Value:    plain,
			Domain:   host,
			HostOnly: !strings.HasPrefix(host, "."),
			Path:     path.String,
			Expires:  chromeTime(expiresUTC.Int64),
			Secure:   isSecure.Int64 != 0,
			HTTPOnly: isHTTPOnly.Int64 != 0,
			SameSite: chromeSameSite(sameSite.Int64),
			Created:  chromeTime(creationUTC.Int64),
			Accessed: chromeTime(lastAccessUTC.Int64),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// If nothing decrypted and we saw failures, surface the reason.
	if len(cookies) == 0 && firstDecErr != nil {
		return nil, firstDecErr
	}
	return cookies, nil
}

// decryptValue returns the plaintext for a row: the stored plaintext value when
// there is no encrypted blob, otherwise the decrypted encrypted_value.
func decryptValue(encrypted []byte, plaintext string, dec decryptor) (string, error) {
	if len(encrypted) == 0 {
		return plaintext, nil
	}
	out, err := dec.decrypt(encrypted)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// isDecryptError reports whether err is one of the decrypt sentinels, used by
// callers that want to treat "can't decrypt here" distinctly.
func isDecryptError(err error) bool {
	return errors.Is(err, ErrAppBound) || errors.Is(err, ErrNeedsWindows)
}
