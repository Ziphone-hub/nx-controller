package registry

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"nx-controller/internal/regprotocol"
)

const discoveryTTL = 24 * time.Hour

type PendingDiscovery struct {
	ID          string    `json:"request_id"`
	MAC         string    `json:"mac"`
	ExpiresAt   time.Time `json:"expires_at"`
	Replacement bool      `json:"replacement"`
}

func createDiscoverySchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE discovery_requests (
			id TEXT PRIMARY KEY NOT NULL,
			mac TEXT NOT NULL,
			public_key TEXT NOT NULL,
			poll_digest BLOB NOT NULL UNIQUE CHECK(length(poll_digest) = 32),
			expires_at TEXT NOT NULL,
			approved INTEGER NOT NULL DEFAULT 0 CHECK(approved IN (0, 1)),
			UNIQUE(mac, public_key)
		) STRICT;
		CREATE INDEX discovery_requests_by_expiry ON discovery_requests(approved, expires_at);
		PRAGMA user_version = 8;
	`)
	return err
}

func createDiscoveryReplacementSchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		ALTER TABLE discovery_requests ADD COLUMN previous_public_key TEXT NOT NULL DEFAULT '';
		CREATE TABLE discovery_peer_replacements (
			mac TEXT NOT NULL REFERENCES devices(mac) ON DELETE CASCADE,
			previous_public_key TEXT NOT NULL,
			PRIMARY KEY (mac, previous_public_key)
		) STRICT;
		CREATE TRIGGER discovery_device_deleted AFTER DELETE ON devices
		BEGIN
			DELETE FROM discovery_requests WHERE mac = OLD.mac;
		END;
		CREATE TRIGGER discovery_device_changed AFTER UPDATE OF public_key, address_offset ON devices
		WHEN OLD.public_key <> NEW.public_key OR OLD.address_offset <> NEW.address_offset
		BEGIN
			DELETE FROM discovery_requests WHERE mac = OLD.mac AND (approved = 0 OR public_key <> NEW.public_key);
			DELETE FROM discovery_peer_replacements WHERE mac = OLD.mac AND OLD.address_offset <> NEW.address_offset;
		END;
		PRAGMA user_version = 9;
	`)
	return err
}

func createReleasedPeerSchema(ctx context.Context, tx *sql.Tx) error {
	// Retain the identity for an address after its device row is removed. A
	// previously approved key may still be active if a reload was interrupted.
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE released_wireguard_peers (
			address_offset INTEGER NOT NULL CHECK (address_offset BETWEEN 2 AND 4094),
			public_key TEXT NOT NULL,
			PRIMARY KEY (address_offset, public_key)
		) STRICT;
		CREATE TRIGGER record_released_wireguard_peers BEFORE DELETE ON devices
		BEGIN
			INSERT INTO released_wireguard_peers (address_offset, public_key)
			SELECT OLD.address_offset, OLD.public_key
			UNION ALL
			SELECT OLD.address_offset, previous_public_key FROM discovery_peer_replacements WHERE mac = OLD.mac
			ON CONFLICT DO NOTHING;
		END;
		PRAGMA user_version = 10;
	`)
	return err
}

type discoveryRequest struct {
	id, mac, key, expiry string
	previousKey          string
	poll                 []byte
	approved             bool
	offset               sql.NullInt64
}

const discoveryRow = `SELECT r.id, r.mac, r.public_key, r.expires_at, r.previous_public_key, r.poll_digest, r.approved, d.address_offset
	FROM discovery_requests AS r LEFT JOIN devices AS d ON r.mac = d.mac AND r.public_key = d.public_key`

const validDiscoveryCandidate = `r.previous_public_key = COALESCE((SELECT public_key FROM devices WHERE mac = r.mac), '')
	AND NOT EXISTS(SELECT 1 FROM devices WHERE public_key = r.public_key)`

func readDiscovery(row *sql.Row) (discoveryRequest, error) {
	var r discoveryRequest
	err := row.Scan(&r.id, &r.mac, &r.key, &r.expiry, &r.previousKey, &r.poll, &r.approved, &r.offset)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return r, err
}

func (r discoveryRequest) result(now time.Time) (RegistrationResult, error) {
	if r.approved {
		if !r.offset.Valid {
			return RegistrationResult{}, ErrNotFound
		}
		return registeredResult(vpnAddress(int(r.offset.Int64))), nil
	}
	if r.expiry <= registrationDeadline(now) || r.offset.Valid {
		return RegistrationResult{}, ErrNotFound
	}
	result, err := pendingResult(r.id, r.expiry)
	if err != nil {
		return RegistrationResult{}, err
	}
	result.DiscoveryCode, err = regprotocol.DiscoveryVerificationCode(r.key)
	return result, err
}

// SubmitDiscovery records a new candidate after key ownership was verified.
// Pending candidates receive neither a device record nor a WireGuard address.
// A changed key for a known MAC is bound to the existing identity for approval.
func (s *Store) SubmitDiscovery(ctx context.Context, mac, key string, poll [32]byte, now time.Time) (RegistrationResult, error) {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return RegistrationResult{}, err
	}
	if err := validatePublicKey(key); err != nil {
		return RegistrationResult{}, err
	}
	if poll == ([32]byte{}) {
		return RegistrationResult{}, ErrUnauthorized
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RegistrationResult{}, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM discovery_requests AS r
		WHERE (approved = 0 AND (expires_at <= ? OR NOT (`+validDiscoveryCandidate+`))) OR
		(approved = 1 AND NOT EXISTS(SELECT 1 FROM devices WHERE mac = r.mac AND public_key = r.public_key))`,
		registrationDeadline(now)); err != nil {
		return RegistrationResult{}, err
	}
	request, err := readDiscovery(tx.QueryRowContext(ctx, discoveryRow+" WHERE r.mac = ? AND r.public_key = ?", mac, key))
	if err == nil {
		if subtle.ConstantTimeCompare(request.poll, poll[:]) != 1 {
			return RegistrationResult{}, ErrPollSecretInUse
		}
		return request.result(now)
	}
	if !errors.Is(err, ErrNotFound) {
		return RegistrationResult{}, err
	}
	previousKey, err := discoveryPreviousKey(ctx, tx, mac, key)
	if err != nil {
		return RegistrationResult{}, err
	}
	var total, forMAC int
	var pollInUse bool
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(CASE WHEN mac = ? THEN 1 END),
		EXISTS(SELECT 1 FROM discovery_requests WHERE poll_digest = ?)
		FROM discovery_requests WHERE approved = 0`, mac, poll[:]).Scan(&total, &forMAC, &pollInUse); err != nil {
		return RegistrationResult{}, err
	}
	if pollInUse {
		return RegistrationResult{}, ErrPollSecretInUse
	}
	if total >= maxPending || forMAC >= maxPendingPerDevice {
		return RegistrationResult{}, ErrPendingCapacity
	}
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return RegistrationResult{}, err
	}
	request = discoveryRequest{
		id: hex.EncodeToString(randomID[:]), mac: mac, key: key,
		expiry: registrationDeadline(now.Add(discoveryTTL)), poll: poll[:], previousKey: previousKey,
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_requests (id, mac, public_key, poll_digest, expires_at, previous_public_key)
		VALUES (?, ?, ?, ?, ?, ?)`, request.id, mac, key, poll[:], request.expiry, previousKey); err != nil {
		return RegistrationResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return RegistrationResult{}, err
	}
	return request.result(now)
}

func discoveryPreviousKey(ctx context.Context, tx *sql.Tx, mac, key string) (string, error) {
	var previousKey string
	err := tx.QueryRowContext(ctx, "SELECT public_key FROM devices WHERE mac = ?", mac).Scan(&previousKey)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if previousKey == key {
		return "", ErrAlreadyEnrolled
	}
	if err := checkPublicKeyAvailable(ctx, tx, key); err != nil {
		return "", err
	}
	return previousKey, nil
}

func (s *Store) DiscoveryStatus(ctx context.Context, poll [32]byte, now time.Time) (RegistrationResult, error) {
	request, err := readDiscovery(s.db.QueryRowContext(ctx, discoveryRow+` WHERE r.poll_digest = ?
		AND (r.approved = 1 OR (`+validDiscoveryCandidate+`))`, poll[:]))
	if err != nil {
		return RegistrationResult{}, err
	}
	return request.result(now)
}

// CheckApprovedDiscoveryIdentity authorizes the current accepted device on its
// assigned address. Approval remains valid after the pending request deadline.
func (s *Store) CheckApprovedDiscoveryIdentity(ctx context.Context, mac, key, address string) error {
	var offset int
	err := s.db.QueryRowContext(ctx, `
		SELECT d.address_offset FROM devices AS d
		JOIN discovery_requests AS r ON r.mac = d.mac AND r.public_key = d.public_key
		WHERE d.mac = ? AND d.public_key = ? AND d.blocked = 0 AND r.approved = 1
	`, mac, key).Scan(&offset)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && vpnAddress(offset) != address) {
		return ErrWireGuardJobIdentity
	}
	return err
}

func (s *Store) PendingDiscoveries(ctx context.Context, now time.Time) ([]PendingDiscovery, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.id, r.mac, r.expires_at, r.previous_public_key <> '' FROM discovery_requests AS r
		WHERE r.approved = 0 AND r.expires_at > ? AND `+validDiscoveryCandidate+`
		ORDER BY r.expires_at, r.id`, registrationDeadline(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	requests := []PendingDiscovery{}
	for rows.Next() {
		var request PendingDiscovery
		var expiry string
		if err := rows.Scan(&request.ID, &request.MAC, &expiry, &request.Replacement); err != nil {
			return nil, err
		}
		request.ExpiresAt, err = time.Parse(deadlineLayout, expiry)
		if err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	return requests, rows.Err()
}

// ApproveDiscovery retains the code-based flow for first registrations.
func (s *Store) ApproveDiscovery(ctx context.Context, id, code string, now time.Time) (RegistrationResult, error) {
	return s.approveDiscovery(ctx, id, false, &code, now)
}

// AcceptDiscovery is for authenticated administrator actions. replacement must
// match the request so an ordinary approval cannot be used to replace a key.
func (s *Store) AcceptDiscovery(ctx context.Context, id string, replacement bool, now time.Time) (RegistrationResult, error) {
	return s.approveDiscovery(ctx, id, replacement, nil, now)
}

func (s *Store) approveDiscovery(ctx context.Context, id string, replacement bool, code *string, now time.Time) (RegistrationResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RegistrationResult{}, err
	}
	defer tx.Rollback()

	request, err := readDiscovery(tx.QueryRowContext(ctx, discoveryRow+" WHERE r.id = ?", id))
	if err != nil {
		return RegistrationResult{}, err
	}
	if code != nil {
		expected, err := regprotocol.DiscoveryVerificationCode(request.key)
		if err != nil {
			return RegistrationResult{}, err
		}
		if subtle.ConstantTimeCompare([]byte(strings.ToUpper(strings.TrimSpace(*code))), []byte(expected)) != 1 {
			return RegistrationResult{}, ErrUnauthorized
		}
	}
	if replacement != (request.previousKey != "") {
		return RegistrationResult{}, ErrAlreadyEnrolled
	}
	if request.approved || request.expiry <= registrationDeadline(now) {
		return request.result(now)
	}
	previousKey, err := discoveryPreviousKey(ctx, tx, request.mac, request.key)
	if err != nil {
		return RegistrationResult{}, err
	}
	if previousKey != request.previousKey {
		return RegistrationResult{}, ErrAlreadyEnrolled
	}
	// Mark the receipt first, so the identity-change trigger revokes competing
	// requests and keeps only this approved identity. Neither is visible before commit.
	if _, err := tx.ExecContext(ctx, "UPDATE discovery_requests SET approved = 1 WHERE id = ?", id); err != nil {
		return RegistrationResult{}, err
	}
	var result RegistrationResult
	action := "discovery_approved"
	if replacement {
		result, err = s.replaceDiscoveryIdentity(ctx, tx, request, now)
		action = "discovery_replaced"
	} else {
		var device Device
		device, err = s.registerNewDevice(ctx, tx, request.mac, request.key, now)
		result = registeredResult(device.Address)
	}
	if err != nil {
		return RegistrationResult{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM discovery_requests
		WHERE approved = 0 AND (mac = ? OR public_key = ?)`, request.mac, request.key); err != nil {
		return RegistrationResult{}, err
	}
	if err := recordAdminAction(ctx, tx, action, id, []string{request.mac}, now); err != nil {
		return RegistrationResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return RegistrationResult{}, err
	}
	return result, nil
}

func (s *Store) replaceDiscoveryIdentity(ctx context.Context, tx *sql.Tx, request discoveryRequest, now time.Time) (RegistrationResult, error) {
	timestamp, err := now.UTC().MarshalText()
	if err != nil {
		return RegistrationResult{}, err
	}
	var offset int
	// A factory reinstall starts a fresh plan at version one. The key-change
	// trigger supersedes old queued and active jobs in this same transaction.
	err = tx.QueryRowContext(ctx, `UPDATE devices
		SET public_key = ?, updated_at = ?, config_version = 1
		WHERE mac = ? AND public_key = ? RETURNING address_offset`,
		request.key, string(timestamp), request.mac, request.previousKey).Scan(&offset)
	if errors.Is(err, sql.ErrNoRows) {
		return RegistrationResult{}, ErrNotFound
	}
	if err != nil {
		return RegistrationResult{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_peer_replacements (mac, previous_public_key)
		VALUES (?, ?) ON CONFLICT DO NOTHING`, request.mac, request.previousKey); err != nil {
		return RegistrationResult{}, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM registration_requests WHERE mac = ?", request.mac); err != nil {
		return RegistrationResult{}, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM enrollment_invites WHERE mac = ?", request.mac); err != nil {
		return RegistrationResult{}, err
	}
	return registeredResult(vpnAddress(offset)), nil
}
