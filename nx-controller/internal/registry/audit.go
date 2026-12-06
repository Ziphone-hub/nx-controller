package registry

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

const adminAuditRetention = 30 * 24 * time.Hour

type AdminAuditEntry struct {
	ID        int64     `json:"id"`
	Action    string    `json:"action"`
	Subject   string    `json:"subject,omitempty"`
	MACs      []string  `json:"macs"`
	CreatedAt time.Time `json:"created_at"`
}

type AdminAuditList struct {
	Entries []AdminAuditEntry `json:"entries"`
	Total   int               `json:"total"`
	Limit   int               `json:"limit"`
	Offset  int               `json:"offset"`
}

func createAdminAuditSchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE admin_audit (
			id INTEGER PRIMARY KEY,
			action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 48),
			subject TEXT NOT NULL CHECK (length(subject) <= 64),
			macs TEXT NOT NULL CHECK (length(macs) <= 10001 AND json_valid(macs)),
			created_at_ms INTEGER NOT NULL
		) STRICT;
		CREATE INDEX admin_audit_by_date ON admin_audit(created_at_ms, id);
		PRAGMA user_version = 5;
	`)
	return err
}

func recordAdminAction(ctx context.Context, tx *sql.Tx, action, subject string, macs []string, now time.Time) error {
	if macs == nil {
		macs = []string{}
	}
	encoded, err := json.Marshal(macs)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_audit WHERE created_at_ms <= ?`, now.Add(-adminAuditRetention).UnixMilli()); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO admin_audit (action, subject, macs, created_at_ms) VALUES (?, ?, ?, ?)`,
		action, subject, string(encoded), now.UnixMilli())
	return err
}

// PruneAdminAudit removes entries outside the administrator's retention window.
func (s *Store) PruneAdminAudit(ctx context.Context, now time.Time) error {
	if now.IsZero() {
		return ErrInvalidListOptions
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_audit WHERE created_at_ms <= ?`, now.Add(-adminAuditRetention).UnixMilli())
	return err
}

// ListAdminAudit returns actions still within the last 30 days.
func (s *Store) ListAdminAudit(ctx context.Context, limit, offset int, now time.Time) (AdminAuditList, error) {
	if limit < 1 || limit > 100 || offset < 0 || now.IsZero() {
		return AdminAuditList{}, ErrInvalidListOptions
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AdminAuditList{}, err
	}
	defer tx.Rollback()
	cutoff := now.Add(-adminAuditRetention).UnixMilli()
	list := AdminAuditList{Entries: []AdminAuditEntry{}, Limit: limit, Offset: offset}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM admin_audit WHERE created_at_ms > ?`, cutoff).Scan(&list.Total); err != nil {
		return AdminAuditList{}, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT id, action, subject, macs, created_at_ms FROM admin_audit
		WHERE created_at_ms > ? ORDER BY created_at_ms DESC, id DESC LIMIT ? OFFSET ?`, cutoff, limit, offset)
	if err != nil {
		return AdminAuditList{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var entry AdminAuditEntry
		var macs []byte
		var at int64
		if err := rows.Scan(&entry.ID, &entry.Action, &entry.Subject, &macs, &at); err != nil {
			return AdminAuditList{}, err
		}
		if err := json.Unmarshal(macs, &entry.MACs); err != nil {
			return AdminAuditList{}, err
		}
		entry.CreatedAt = time.UnixMilli(at).UTC()
		list.Entries = append(list.Entries, entry)
	}
	return list, rows.Err()
}
