// Package browserdb opens a browser's SQLite cookie database in a WAL-safe,
// read-only-ish way that works even while the browser is running.
//
// Both Firefox (cookies.sqlite) and Chromium-family browsers (Cookies) keep
// their cookie store in SQLite with WAL journaling, and hold it open while the
// browser runs. Rather than risk lock contention or reading a stale snapshot,
// Open copies the database and its -wal/-shm sidecars to a temporary directory
// and opens the copy, letting SQLite merge any un-checkpointed WAL data.
package browserdb

import (
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// Open opens the SQLite database at dbPath in a WAL-safe way. It copies the
// database plus any -wal/-shm sidecars to a temp directory and opens the copy
// read-write, so SQLite can merge un-checkpointed WAL data without disturbing
// (or being blocked by) a running browser. The returned cleanup removes the
// temp copy and must be called. If copying fails, it falls back to opening the
// original read-only and immutable (ignores locks; may miss WAL rows).
func Open(dbPath string) (*sql.DB, func(), error) {
	if !fileExists(dbPath) {
		return nil, nil, fmt.Errorf("browserdb: database not found: %s", dbPath)
	}

	base := filepath.Base(dbPath)
	tmpDir, err := os.MkdirTemp("", "cookiecracker-*")
	if err == nil {
		tmpDB := filepath.Join(tmpDir, base)
		if copyErr := CopyFile(dbPath, tmpDB); copyErr == nil {
			// Best-effort copy of sidecars; absence is fine.
			_ = CopyFile(dbPath+"-wal", tmpDB+"-wal")
			_ = CopyFile(dbPath+"-shm", tmpDB+"-shm")

			db, openErr := sql.Open("sqlite", tmpDB)
			if openErr == nil {
				return db, func() {
					db.Close()
					os.RemoveAll(tmpDir)
				}, nil
			}
			os.RemoveAll(tmpDir)
			return nil, nil, openErr
		}
		os.RemoveAll(tmpDir)
	}

	dsn := "file:" + dbPath + "?mode=ro&immutable=1"
	db, openErr := sql.Open("sqlite", dsn)
	if openErr != nil {
		return nil, nil, openErr
	}
	return db, func() { db.Close() }, nil
}

// CopyFile copies src to dst, returning any error. It is used for the cookie
// database and its WAL sidecars.
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
