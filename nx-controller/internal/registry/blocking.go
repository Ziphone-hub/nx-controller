package registry

import "context"

// SetDeviceBlocked records the remote-management policy of an existing
// device without changing its WireGuard registration.
func (s *Store) SetDeviceBlocked(ctx context.Context, mac string, blocked bool) error {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, "UPDATE devices SET blocked = ? WHERE mac = ?", blocked, mac)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrNotFound
	}
	return nil
}
