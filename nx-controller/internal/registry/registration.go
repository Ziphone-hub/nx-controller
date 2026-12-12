package registry

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

var (
	ErrUnauthorized    = errors.New("invalid or unconfigured registration token")
	ErrPendingCapacity = errors.New("registration request limit reached")
	ErrPollSecretInUse = errors.New("polling secret already belongs to another identity")
)

const (
	RegistrationPending    = "pending"
	RegistrationRegistered = "registered"
	registrationTTL        = 7 * 24 * time.Hour
	maxPending             = 500
	maxPendingPerDevice    = 3
	deadlineLayout         = "2006-01-02T15:04:05.000000000Z"
)

type RegistrationResult struct {
	Status        string     `json:"status"`
	Address       string     `json:"address,omitempty"`
	RequestID     string     `json:"request_id,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	DiscoveryCode string     `json:"verification_code,omitempty"`
}

type PendingRegistration struct {
	ID        string    `json:"request_id"`
	MAC       string    `json:"mac"`
	PublicKey string    `json:"public_key"`
	ExpiresAt time.Time `json:"expires_at"`
}

func createRegistrationSchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE registration_token (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			digest BLOB NOT NULL CHECK (length(digest) = 32)
		) STRICT;
		CREATE TABLE registration_requests (
			id TEXT PRIMARY KEY NOT NULL,
			mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
			public_key TEXT NOT NULL,
			previous_public_key TEXT NOT NULL,
			previous_version INTEGER NOT NULL,
			poll_digest BLOB NOT NULL UNIQUE CHECK (length(poll_digest) = 32),
			expires_at TEXT NOT NULL,
			approved_version INTEGER,
			UNIQUE (mac, public_key)
		) STRICT;
		CREATE INDEX registration_requests_by_expiry ON registration_requests(expires_at);
		PRAGMA user_version = 2;
	`)
	return err
}

func (s *Store) SetRegistrationToken(ctx context.Context, digest [32]byte) error {
	_, err := s.db.ExecContext(ctx, setRegistrationToken, digest[:])
	return err
}

const setRegistrationToken = `
		INSERT INTO registration_token (id, digest) VALUES (1, ?)
		ON CONFLICT (id) DO UPDATE SET digest = excluded.digest
	`

// RotateRegistrationToken replaces only the registration credential and
// records the operator action. Existing identities and polling receipts are
// independent of this shared token.
func (s *Store) RotateRegistrationToken(ctx context.Context, digest [32]byte, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, setRegistrationToken, digest[:]); err != nil {
		return err
	}
	if err := recordAdminAction(ctx, tx, "registration_token_rotated", "", nil, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AuthorizeRegistration(ctx context.Context, digest [32]byte) error {
	row := s.db.QueryRowContext(ctx, "SELECT digest FROM registration_token WHERE id = 1")
	return checkRegistrationToken(row, digest)
}

func checkRegistrationToken(row *sql.Row, digest [32]byte) error {
	var current []byte
	if err := row.Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		return err
	}
	if subtle.ConstantTimeCompare(digest[:], current) != 1 {
		return ErrUnauthorized
	}
	return nil
}

// SubmitRegistration persists an identity after the caller verifies proof of
// possession. Authorization and registry writes use the same transaction so a
// rotated token cannot authorize a later write.
func (s *Store) SubmitRegistration(ctx context.Context, mac, key string, tokenDigest, pollDigest [32]byte, now time.Time) (RegistrationResult, error) {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return RegistrationResult{}, err
	}
	if err := validatePublicKey(key); err != nil {
		return RegistrationResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RegistrationResult{}, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx, "SELECT digest FROM registration_token WHERE id = 1")
	if err := checkRegistrationToken(row, tokenDigest); err != nil {
		return RegistrationResult{}, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM registration_requests WHERE expires_at <= ?", registrationDeadline(now)); err != nil {
		return RegistrationResult{}, err
	}
	device, err := scanDevice(tx.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM devices WHERE mac = ?", mac))
	if errors.Is(err, ErrNotFound) {
		device, err = s.registerNewDevice(ctx, tx, mac, key, now)
	}
	if err != nil {
		return RegistrationResult{}, err
	}
	result, err := recordRegistration(ctx, tx, device, key, pollDigest, now)
	if err != nil {
		return RegistrationResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return RegistrationResult{}, err
	}
	return result, nil
}

func recordRegistration(ctx context.Context, tx *sql.Tx, device Device, key string, pollDigest [32]byte, now time.Time) (RegistrationResult, error) {
	var pollInUse bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM registration_requests
			WHERE poll_digest = ? AND (mac != ? OR public_key != ?))
	`, pollDigest[:], device.MAC, key).Scan(&pollInUse); err != nil {
		return RegistrationResult{}, err
	}
	if pollInUse {
		return RegistrationResult{}, ErrPollSecretInUse
	}
	var approvedVersion *int
	if device.PublicKey == key {
		approvedVersion = &device.ConfigVersion
	} else {
		if err := checkPublicKeyAvailable(ctx, tx, key); err != nil {
			return RegistrationResult{}, err
		}
		if err := checkPendingCapacity(ctx, tx, device.MAC, key); err != nil {
			return RegistrationResult{}, err
		}
	}
	var identifier [16]byte
	if _, err := rand.Read(identifier[:]); err != nil {
		return RegistrationResult{}, fmt.Errorf("create registration request ID: %w", err)
	}
	var id, expiresAt string
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO registration_requests
			(id, mac, public_key, previous_public_key, previous_version, poll_digest, expires_at, approved_version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (mac, public_key) DO UPDATE SET
			poll_digest = excluded.poll_digest,
			expires_at = CASE WHEN excluded.approved_version IS NULL THEN registration_requests.expires_at ELSE excluded.expires_at END,
			previous_public_key = excluded.previous_public_key,
			previous_version = excluded.previous_version,
			approved_version = excluded.approved_version
		RETURNING id, expires_at
	`, hex.EncodeToString(identifier[:]), device.MAC, key, device.PublicKey, device.ConfigVersion,
		pollDigest[:], registrationDeadline(now.Add(registrationTTL)), approvedVersion).Scan(&id, &expiresAt); err != nil {
		return RegistrationResult{}, err
	}
	if approvedVersion != nil {
		return registeredResult(device.Address), nil
	}
	return pendingResult(id, expiresAt)
}

func checkPendingCapacity(ctx context.Context, tx *sql.Tx, mac, key string) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM registration_requests WHERE mac = ? AND public_key = ?)
	`, mac, key).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	var total, forMAC int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*), COUNT(CASE WHEN mac = ? THEN 1 END)
		FROM registration_requests WHERE approved_version IS NULL
	`, mac).Scan(&total, &forMAC); err != nil {
		return err
	}
	if total >= maxPending || forMAC >= maxPendingPerDevice {
		return ErrPendingCapacity
	}
	return nil
}

func (s *Store) RegistrationStatus(ctx context.Context, pollDigest [32]byte, now time.Time) (RegistrationResult, error) {
	var id, expiry string
	var approved bool
	var offset int
	err := s.db.QueryRowContext(ctx, `
		SELECT r.id, r.expires_at, r.approved_version IS NOT NULL, d.address_offset
		FROM registration_requests AS r JOIN devices AS d ON r.mac = d.mac
		WHERE r.poll_digest = ? AND r.expires_at > ?
			AND (
				(r.approved_version IS NULL AND r.previous_version = d.config_version AND r.previous_public_key = d.public_key)
				OR (r.approved_version = d.config_version AND r.public_key = d.public_key)
			)
	`, pollDigest[:], registrationDeadline(now)).Scan(&id, &expiry, &approved, &offset)
	if errors.Is(err, sql.ErrNoRows) {
		return RegistrationResult{}, ErrNotFound
	}
	if err != nil {
		return RegistrationResult{}, err
	}
	if approved {
		return registeredResult(vpnAddress(offset)), nil
	}
	return pendingResult(id, expiry)
}

func (s *Store) PendingRegistrations(ctx context.Context, now time.Time) ([]PendingRegistration, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.id, r.mac, r.public_key, r.expires_at
		FROM registration_requests AS r JOIN devices AS d ON r.mac = d.mac
		WHERE r.approved_version IS NULL AND r.expires_at > ?
			AND r.previous_version = d.config_version AND r.previous_public_key = d.public_key
		ORDER BY r.expires_at, r.id
	`, registrationDeadline(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	requests := make([]PendingRegistration, 0)
	for rows.Next() {
		var request PendingRegistration
		var expiry string
		if err := rows.Scan(&request.ID, &request.MAC, &request.PublicKey, &expiry); err != nil {
			return nil, err
		}
		request.ExpiresAt, err = time.Parse(deadlineLayout, expiry)
		if err != nil {
			return nil, fmt.Errorf("decode registration deadline: %w", err)
		}
		requests = append(requests, request)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return requests, nil
}

func (s *Store) ApproveRegistration(ctx context.Context, id string, now time.Time) (RegistrationResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RegistrationResult{}, err
	}
	defer tx.Rollback()

	var mac, key, previousKey string
	var previousVersion, offset int
	var approvedVersion sql.NullInt64
	err = tx.QueryRowContext(ctx, `
		SELECT r.mac, r.public_key, r.previous_public_key, r.previous_version, r.approved_version, d.address_offset
		FROM registration_requests AS r JOIN devices AS d ON r.mac = d.mac
		WHERE r.id = ? AND r.expires_at > ?
			AND (
				(r.approved_version IS NULL AND r.previous_version = d.config_version AND r.previous_public_key = d.public_key)
				OR (r.approved_version = d.config_version AND r.public_key = d.public_key)
			)
	`, id, registrationDeadline(now)).Scan(&mac, &key, &previousKey, &previousVersion, &approvedVersion, &offset)
	if errors.Is(err, sql.ErrNoRows) {
		return RegistrationResult{}, ErrNotFound
	}
	if err != nil {
		return RegistrationResult{}, err
	}
	if approvedVersion.Valid {
		return registeredResult(vpnAddress(offset)), nil
	}
	if err := checkPublicKeyAvailable(ctx, tx, key); err != nil {
		return RegistrationResult{}, err
	}
	updatedAt, err := now.UTC().MarshalText()
	if err != nil {
		return RegistrationResult{}, fmt.Errorf("encode registration approval time: %w", err)
	}
	var newVersion int
	err = tx.QueryRowContext(ctx, `
		UPDATE devices SET public_key = ?, name = ?, updated_at = ?, config_version = config_version + 1
		WHERE mac = ? AND public_key = ? AND config_version = ? RETURNING config_version
	`, key, s.registrationName(mac, now), string(updatedAt), mac, previousKey, previousVersion).Scan(&newVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return RegistrationResult{}, ErrNotFound
	}
	if err != nil {
		return RegistrationResult{}, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE registration_requests SET approved_version = ? WHERE id = ?", newVersion, id); err != nil {
		return RegistrationResult{}, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM registration_requests WHERE mac = ? AND id != ?", mac, id); err != nil {
		return RegistrationResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return RegistrationResult{}, err
	}
	return registeredResult(vpnAddress(offset)), nil
}

func registrationDeadline(value time.Time) string {
	return value.UTC().Format(deadlineLayout)
}

func pendingResult(id, expiry string) (RegistrationResult, error) {
	expiresAt, err := time.Parse(deadlineLayout, expiry)
	if err != nil {
		return RegistrationResult{}, fmt.Errorf("decode registration deadline: %w", err)
	}
	return RegistrationResult{Status: RegistrationPending, RequestID: id, ExpiresAt: &expiresAt}, nil
}

func registeredResult(address string) RegistrationResult {
	return RegistrationResult{Status: RegistrationRegistered, Address: address}
}
