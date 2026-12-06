package registry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

var ErrInvalidBulkOperation = errors.New("invalid bulk device operation")

// BulkManageDevices atomically updates the selected records and audit trail.
// Applying a new WireGuard plan is a separate operation.
func (s *Store) BulkManageDevices(ctx context.Context, operation string, macs []string, now time.Time) (int, error) {
	var action string
	switch operation {
	case "block":
		action = "devices_blocked"
	case "unblock":
		action = "devices_unblocked"
	case "delete":
		action = "devices_deleted"
	default:
		return 0, ErrInvalidBulkOperation
	}
	if len(macs) == 0 || len(macs) > maxDevices || now.IsZero() {
		return 0, ErrInvalidBulkOperation
	}
	targets := make([]string, 0, len(macs))
	seen := make(map[string]bool, len(macs))
	for _, value := range macs {
		mac, err := canonicalMAC(value)
		if err != nil {
			return 0, err
		}
		if seen[mac] {
			return 0, ErrInvalidBulkOperation
		}
		seen[mac] = true
		targets = append(targets, mac)
	}
	sort.Strings(targets)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	updated := make([]string, 0, len(targets))
	for _, mac := range targets {
		if operation == "delete" {
			result, err := tx.ExecContext(ctx, `DELETE FROM devices WHERE mac = ?`, mac)
			if err := requireChangedRow(result, err); err != nil {
				return 0, fmt.Errorf("%s: %w", mac, err)
			}
		} else {
			var blocked bool
			err := tx.QueryRowContext(ctx, `SELECT blocked FROM devices WHERE mac = ?`, mac).Scan(&blocked)
			if errors.Is(err, sql.ErrNoRows) {
				return 0, fmt.Errorf("%s: %w", mac, ErrNotFound)
			}
			if err != nil {
				return 0, err
			}
			want := operation == "block"
			if blocked == want {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE devices SET blocked = ? WHERE mac = ?`, want, mac); err != nil {
				return 0, err
			}
		}
		updated = append(updated, mac)
	}
	if len(updated) != 0 {
		if err := recordAdminAction(ctx, tx, action, "", updated, now); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(updated), nil
}
