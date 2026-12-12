// Package registry stores the identities verified by the registration layer.
package registry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	_ "time/tzdata" // OpenWrt does not necessarily ship the Moscow timezone.

	"modernc.org/sqlite"
)

var (
	ErrNotFound         = errors.New("device not found")
	ErrApprovalRequired = errors.New("a new key for this MAC requires administrator approval")
	ErrKeyInUse         = errors.New("public key already belongs to another device")
	ErrCapacity         = errors.New("registry has reached its limit of 500 devices")
	ErrInvalidMAC       = errors.New("invalid device MAC address")
	ErrInvalidPublicKey = errors.New("invalid WireGuard public key")
	ErrSchemaVersion    = errors.New("unsupported NX Controller database schema")
)

const (
	schemaVersion = 10
	applicationID = 0x4e584354 // NXCT
)

type Store struct {
	db     *sql.DB
	moscow *time.Location
}

// Open initializes or reopens a registry at path, a local SQLite database file.
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" || path == ":memory:" {
		return nil, errors.New("a registry database file path is required")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	if err := prepareDatabaseFile(path); err != nil {
		return nil, fmt.Errorf("prepare registry database: %w", err)
	}
	moscow, err := time.LoadLocation("Europe/Moscow")
	if err != nil {
		return nil, fmt.Errorf("load registry timezone: %w", err)
	}

	uriPath := filepath.ToSlash(path)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	uri := url.URL{Scheme: "file", Path: uriPath}
	options := url.Values{
		"mode":    {"rw"},
		"_txlock": {"immediate"},
		"_pragma": {"busy_timeout(5000)", "foreign_keys(1)", "synchronous(FULL)"},
	}
	uri.RawQuery = options.Encode()
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("open registry database: %w", err)
	}
	// Each writer starts an immediate transaction. Separate Store values and
	// processes serialize through SQLite's file lock.
	db.SetMaxOpenConns(1)
	if err := initialize(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, moscow: moscow}, nil
}

func prepareDatabaseFile(path string) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	dir, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	if !dir.IsDir() || runtime.GOOS != "windows" && dir.Mode().Perm()&0o022 != 0 {
		return errors.New("registry directory must be a real directory writable only by its owner")
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	switch {
	case err == nil:
		if err := f.Close(); err != nil {
			return err
		}
	case !errors.Is(err, os.ErrExist):
		return err
	}

	for _, file := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		info, err := os.Lstat(file)
		if file != path && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return errors.New("registry database and sidecars must be regular files accessible only by their owner")
		}
	}
	return nil
}

func initialize(ctx context.Context, db *sql.DB) error {
	// SQLite can report BUSY immediately when changing journal modes even
	// with a busy timeout configured. Retry the initialization after letting
	// another opener complete its transaction.
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := migrate(ctx, db)
		if err == nil {
			var mode string
			err = db.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&mode)
			if err == nil && mode != "wal" {
				err = fmt.Errorf("SQLite selected journal mode %q instead of WAL", mode)
			}
		}
		if err == nil {
			return nil
		}
		var sqliteError *sqlite.Error
		if !errors.As(err, &sqliteError) || sqliteError.Code()&0xff != 5 || time.Now().After(deadline) {
			return fmt.Errorf("initialize registry: %w", err)
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var version, appID int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if version < 0 || version > schemaVersion ||
		(version == 0 && appID != 0) || (version != 0 && appID != applicationID) {
		return fmt.Errorf("%w: application ID %#x, version %d", ErrSchemaVersion, appID, version)
	}
	if version == 0 {
		if err := createDevicesSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version < 2 {
		if err := createRegistrationSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version < 3 {
		if err := createAdminSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version < 4 {
		if err := createWireGuardJobsSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version < 5 {
		if err := createAdminAuditSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version < 6 {
		if err := createFirmwareSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version < 7 {
		if err := createEnrollmentSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version < 8 {
		if err := createDiscoverySchema(ctx, tx); err != nil {
			return err
		}
	}
	if version < 9 {
		if err := createDiscoveryReplacementSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version < 10 {
		if err := createReleasedPeerSchema(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func createDevicesSchema(ctx context.Context, tx *sql.Tx) error {
	var objects int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&objects); err != nil {
		return err
	}
	if objects != 0 {
		return fmt.Errorf("%w: existing unversioned database", ErrSchemaVersion)
	}
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE devices (
			mac TEXT PRIMARY KEY NOT NULL,
			public_key TEXT NOT NULL UNIQUE,
			address_offset INTEGER NOT NULL UNIQUE CHECK (address_offset BETWEEN 2 AND 4094),
			name TEXT NOT NULL,
			registered_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			blocked INTEGER NOT NULL DEFAULT 0 CHECK (blocked IN (0, 1)),
			config_version INTEGER NOT NULL DEFAULT 1 CHECK (config_version >= 1)
		) STRICT;
		PRAGMA application_id = 0x4e584354;
	`)
	return err
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Count(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM devices").Scan(&count)
	return count, err
}

// Check reports any SQLite quick_check findings.
func (s *Store) Check(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, "PRAGMA quick_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	var results int
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return err
		}
		if result != "ok" {
			return fmt.Errorf("SQLite quick_check: %s", result)
		}
		results++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if results != 1 {
		return fmt.Errorf("SQLite quick_check returned %d results", results)
	}
	return nil
}
