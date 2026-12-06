package registry

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"nx-controller/internal/regprotocol"
)

const (
	maxDevices    = 500
	firstOffset   = 2
	lastOffset    = 4094
	deviceColumns = "mac, public_key, address_offset, name, registered_at, updated_at, blocked, config_version"
)

type Device struct {
	MAC           string    `json:"mac"`
	PublicKey     string    `json:"public_key"`
	Address       string    `json:"address"`
	Name          string    `json:"name"`
	RegisteredAt  time.Time `json:"registered_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Blocked       bool      `json:"blocked"`
	ConfigVersion int       `json:"config_version"`
}

func canonicalMAC(value string) (string, error) {
	mac, err := regprotocol.CanonicalMAC(value)
	if err != nil {
		return "", ErrInvalidMAC
	}
	return mac, nil
}

func validatePublicKey(value string) error {
	key, err := regprotocol.ParsePublicKey(value)
	if err != nil || bytes.Equal(key.Bytes(), make([]byte, 32)) {
		return ErrInvalidPublicKey
	}
	return nil
}

func vpnAddress(offset int) string {
	return netip.AddrFrom4([4]byte{10, 250, byte(offset >> 8), byte(offset)}).String()
}

func scanDevice(row *sql.Row) (Device, error) {
	var device Device
	var offset int
	var registeredAt, updatedAt string
	if err := row.Scan(&device.MAC, &device.PublicKey, &offset, &device.Name, &registeredAt,
		&updatedAt, &device.Blocked, &device.ConfigVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Device{}, ErrNotFound
		}
		return Device{}, err
	}
	device.Address = vpnAddress(offset)
	var err error
	if device.RegisteredAt, err = time.Parse(time.RFC3339Nano, registeredAt); err != nil {
		return Device{}, fmt.Errorf("invalid registered_at timestamp: %w", err)
	}
	if device.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt); err != nil {
		return Device{}, fmt.Errorf("invalid updated_at timestamp: %w", err)
	}
	return device, nil
}

func (s *Store) DeviceByMAC(ctx context.Context, mac string) (Device, error) {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return Device{}, err
	}
	return scanDevice(s.db.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM devices WHERE mac = ?", mac))
}

// RegisterVerified records an identity after the caller has verified possession
// of the WireGuard key. Reusing the same MAC and key returns the existing record.
// Changing a key on a known MAC always requires approval from a separate workflow.
func (s *Store) RegisterVerified(ctx context.Context, mac, publicKey string, now time.Time) (Device, error) {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return Device{}, err
	}
	if err := validatePublicKey(publicKey); err != nil {
		return Device{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Device{}, err
	}
	defer tx.Rollback()

	previous, err := scanDevice(tx.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM devices WHERE mac = ?", mac))
	switch {
	case err == nil:
		if previous.PublicKey != publicKey {
			return Device{}, ErrApprovalRequired
		}
		return previous, nil
	case !errors.Is(err, ErrNotFound):
		return Device{}, err
	}
	device, err := s.registerNewDevice(ctx, tx, mac, publicKey, now)
	if err != nil {
		return Device{}, err
	}
	if err := tx.Commit(); err != nil {
		return Device{}, err
	}
	return device, nil
}

func (s *Store) registerNewDevice(ctx context.Context, tx *sql.Tx, mac, publicKey string, now time.Time) (Device, error) {
	if err := checkPublicKeyAvailable(ctx, tx, publicKey); err != nil {
		return Device{}, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM devices").Scan(&count); err != nil {
		return Device{}, err
	}
	if count >= maxDevices {
		return Device{}, ErrCapacity
	}
	offset, err := firstAvailableOffset(ctx, tx)
	if err != nil {
		return Device{}, err
	}
	registeredAt := now.UTC()
	timestamp, err := registeredAt.MarshalText()
	if err != nil {
		return Device{}, fmt.Errorf("encode registration time: %w", err)
	}
	device := Device{
		MAC:           mac,
		PublicKey:     publicKey,
		Address:       vpnAddress(offset),
		Name:          s.registrationName(mac, now),
		RegisteredAt:  registeredAt,
		UpdatedAt:     registeredAt,
		ConfigVersion: 1,
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO devices (mac, public_key, address_offset, name, registered_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, mac, publicKey, offset, device.Name, string(timestamp), string(timestamp)); err != nil {
		return Device{}, err
	}
	return device, nil
}

func (s *Store) registrationName(mac string, now time.Time) string {
	return mac + "_" + now.In(s.moscow).Format("02.01.2006_15-04-05")
}

func checkPublicKeyAvailable(ctx context.Context, tx *sql.Tx, publicKey string) error {
	var inUse bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM devices WHERE public_key = ?)", publicKey).Scan(&inUse); err != nil {
		return err
	}
	if inUse {
		return ErrKeyInUse
	}
	return nil
}

func firstAvailableOffset(ctx context.Context, tx *sql.Tx) (int, error) {
	rows, err := tx.QueryContext(ctx, "SELECT address_offset FROM devices ORDER BY address_offset")
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	next := firstOffset
	for rows.Next() {
		var current int
		if err := rows.Scan(&current); err != nil {
			return 0, err
		}
		if current > next {
			break
		}
		next++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if next > lastOffset {
		return 0, ErrCapacity
	}
	return next, nil
}

func (s *Store) Delete(ctx context.Context, mac string) error {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, "DELETE FROM devices WHERE mac = ?", mac)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}
