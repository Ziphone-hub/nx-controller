package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

func sqliteURI(path, query string) string {
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: query}
	return u.String()
}

func snapshotDatabase(ctx context.Context, source, destination string) error {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("source database must be a regular file")
	}
	if err := savePrivate(destination, nil); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", sqliteURI(source, "mode=ro&_pragma=busy_timeout(5000)"))
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var pageSize, pageCount int64
	err = conn.QueryRowContext(ctx, `SELECT page_size, page_count
		FROM pragma_page_size(), pragma_page_count()`).Scan(&pageSize, &pageCount)
	if err != nil {
		return fmt.Errorf("measure source SQLite database: %w", err)
	}
	if pageSize < 1 || pageCount < 1 || pageCount > maxDataSize/pageSize {
		return errors.New("source SQLite database is empty or exceeds backup size limit")
	}
	err = conn.Raw(func(driverConn any) (failure error) {
		source, ok := driverConn.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		})
		if !ok {
			return errors.New("SQLite online backup is unavailable")
		}
		backup, err := source.NewBackup(sqliteURI(destination, ""))
		if err != nil {
			return err
		}
		defer func() { failure = errors.Join(failure, backup.Finish()) }()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			more, err := backup.Step(256)
			if err == nil {
				if int64(backup.PageCount()) > maxDataSize/pageSize {
					return errors.New("source SQLite database grew beyond the backup size limit")
				}
				if !more {
					return nil
				}
				continue
			}
			var sqliteErr *sqlite.Error
			if !errors.As(err, &sqliteErr) ||
				(sqliteErr.Code()&0xff != sqlite3.SQLITE_BUSY && sqliteErr.Code()&0xff != sqlite3.SQLITE_LOCKED) {
				return err
			}
			timer := time.NewTimer(30 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	})
	if err != nil {
		return fmt.Errorf("take SQLite online backup: %w", err)
	}
	return nil
}

func checkDatabase(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", sqliteURI(path, "mode=ro&immutable=1"))
	if err != nil {
		return err
	}
	defer db.Close()
	var check string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&check); err != nil {
		return fmt.Errorf("check SQLite backup integrity: %w", err)
	}
	if check != "ok" {
		return errors.New("SQLite backup integrity check failed")
	}
	var schema int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil || schema < 1 {
		return errors.New("backup does not contain a valid NX registry schema")
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM devices").Scan(&count); err != nil {
		return fmt.Errorf("check NX device registry: %w", err)
	}
	if schema >= 4 {
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM wireguard_job_targets").Scan(&count); err != nil {
			return fmt.Errorf("check NX job queue: %w", err)
		}
	}
	rows, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("SQLite backup has inconsistent references")
	}
	return rows.Err()
}
