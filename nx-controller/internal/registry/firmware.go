package registry

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrFirmwareBusy  = errors.New("another firmware operation is recorded")
	ErrFirmwareState = errors.New("firmware operation changed")
)

type FirmwareOperation struct {
	ID          string    `json:"id"`
	MAC         string    `json:"mac"`
	SHA256      string    `json:"sha256"`
	Mode        string    `json:"mode"`
	Size        int64     `json:"size"`
	State       string    `json:"state"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	RemoteID    string    `json:"-"`
	PublicKey   string    `json:"-"`
	Address     string    `json:"-"`
	Fingerprint string    `json:"-"`
}

func createFirmwareSchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE firmware_operation (
			slot INTEGER PRIMARY KEY CHECK (slot = 1),
			id TEXT NOT NULL CHECK (length(id) = 32),
			mac TEXT NOT NULL,
			sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
			mode TEXT NOT NULL CHECK (mode IN ('keep', 'clean')),
			size INTEGER NOT NULL CHECK (size BETWEEN 4096 AND 33554432),
			state TEXT NOT NULL CHECK (state IN ('staging', 'verified', 'applying', 'accepted', 'discarding', 'uncertain')),
			created_at_ms INTEGER NOT NULL,
			updated_at_ms INTEGER NOT NULL,
			remote_id TEXT NOT NULL CHECK (length(remote_id) IN (0, 32)),
			public_key TEXT NOT NULL,
			address TEXT NOT NULL,
			fingerprint TEXT NOT NULL,
			CHECK (state IN ('staging', 'uncertain') OR length(remote_id) = 32)
		) STRICT;
		PRAGMA user_version = 6;
	`)
	return err
}

const selectFirmwareOperation = `SELECT id, mac, sha256, mode, size, state, created_at_ms, updated_at_ms,
	remote_id, public_key, address, fingerprint FROM firmware_operation WHERE slot = 1`

func scanFirmwareOperation(row *sql.Row) (FirmwareOperation, error) {
	var operation FirmwareOperation
	var created, updated int64
	err := row.Scan(&operation.ID, &operation.MAC, &operation.SHA256, &operation.Mode, &operation.Size, &operation.State,
		&created, &updated, &operation.RemoteID, &operation.PublicKey, &operation.Address, &operation.Fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return FirmwareOperation{}, ErrNotFound
	}
	if err != nil {
		return FirmwareOperation{}, err
	}
	operation.CreatedAt, operation.UpdatedAt = time.UnixMilli(created).UTC(), time.UnixMilli(updated).UTC()
	return operation, nil
}

func (s *Store) FirmwareOperation(ctx context.Context) (FirmwareOperation, error) {
	return scanFirmwareOperation(s.db.QueryRowContext(ctx, selectFirmwareOperation))
}

// BeginFirmwareOperation reserves the single slot and rechecks the current
// registered identity before recording that a remote stage may start.
func (s *Store) BeginFirmwareOperation(ctx context.Context, operation FirmwareOperation) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := scanFirmwareOperation(tx.QueryRowContext(ctx, selectFirmwareOperation)); !errors.Is(err, ErrNotFound) {
		if err != nil {
			return err
		}
		return ErrFirmwareBusy
	}
	device, err := scanDevice(tx.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM devices WHERE mac = ?", operation.MAC))
	if err != nil {
		return err
	}
	if device.Blocked || device.PublicKey != operation.PublicKey || device.Address != operation.Address {
		return ErrFirmwareState
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO firmware_operation
		(slot, id, mac, sha256, mode, size, state, created_at_ms, updated_at_ms, remote_id, public_key, address, fingerprint)
		VALUES (1, ?, ?, ?, ?, ?, 'staging', ?, ?, '', ?, ?, ?)`, operation.ID, operation.MAC, operation.SHA256,
		operation.Mode, operation.Size, operation.CreatedAt.UnixMilli(), operation.CreatedAt.UnixMilli(),
		operation.PublicKey, operation.Address, operation.Fingerprint)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AdvanceFirmwareOperation(ctx context.Context, id, from, to, remoteID string, now time.Time) (FirmwareOperation, error) {
	switch {
	case from == "staging" && (to == "verified" || to == "uncertain"),
		from == "verified" && (to == "applying" || to == "discarding" || to == "uncertain"),
		from == "applying" && (to == "accepted" || to == "uncertain" || to == "verified"),
		from == "discarding" && (to == "uncertain" || to == "verified"):
	default:
		return FirmwareOperation{}, ErrFirmwareState
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return FirmwareOperation{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE firmware_operation SET state = ?, updated_at_ms = ?,
		remote_id = CASE WHEN ? <> '' THEN ? ELSE remote_id END WHERE slot = 1 AND id = ? AND state = ?`,
		to, now.UnixMilli(), remoteID, remoteID, id, from)
	if err := requireChangedRow(result, err); err != nil {
		if errors.Is(err, ErrNotFound) {
			return FirmwareOperation{}, ErrFirmwareState
		}
		return FirmwareOperation{}, err
	}
	operation, err := scanFirmwareOperation(tx.QueryRowContext(ctx, selectFirmwareOperation))
	if err != nil {
		return FirmwareOperation{}, err
	}
	actions := map[string]string{
		"verified": "firmware_stage_verified", "accepted": "firmware_apply_accepted", "uncertain": "firmware_result_uncertain",
	}
	if action := actions[to]; action != "" && (to != "verified" || from == "staging") {
		if err := recordAdminAction(ctx, tx, action, id, []string{operation.MAC}, now); err != nil {
			return FirmwareOperation{}, err
		}
	}
	return operation, tx.Commit()
}

func (s *Store) ClearFirmwareOperation(ctx context.Context, id, from, action string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	operation, err := scanFirmwareOperation(tx.QueryRowContext(ctx, selectFirmwareOperation))
	if err != nil {
		return err
	}
	if operation.ID != id || operation.State != from {
		return ErrFirmwareState
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM firmware_operation WHERE slot = 1`); err != nil {
		return err
	}
	if action != "" {
		if err := recordAdminAction(ctx, tx, action, id, []string{operation.MAC}, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}
