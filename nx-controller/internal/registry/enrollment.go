package registry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

var ErrAlreadyEnrolled = errors.New("device already has an identity")

func createEnrollmentSchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE enrollment_invites (
			mac TEXT PRIMARY KEY NOT NULL,
			public_key TEXT NOT NULL UNIQUE,
			digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
			expires_at TEXT NOT NULL,
			poll_digest BLOB UNIQUE CHECK(length(poll_digest) = 32),
			receipt_until TEXT,
			CHECK((poll_digest IS NULL) = (receipt_until IS NULL))
		) STRICT;
		PRAGMA user_version = 7;
	`)
	return err
}

// IssueEnrollment authorizes only this MAC and public key. An older unused
// invite for the same device is superseded. Active devices retain their keys.
func (s *Store) IssueEnrollment(ctx context.Context, mac, key string, digest [32]byte, expires, now time.Time) error {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return err
	}
	if err := validatePublicKey(key); err != nil {
		return err
	}
	if digest == ([32]byte{}) || !expires.After(now) || expires.Sub(now) > 30*24*time.Hour {
		return ErrUnauthorized
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM devices WHERE mac = ? OR public_key = ?)", mac, key).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrAlreadyEnrolled
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM enrollment_invites WHERE poll_digest IS NULL AND expires_at <= ?`, registrationDeadline(now)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO enrollment_invites (mac, public_key, digest, expires_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (mac) DO UPDATE SET public_key = excluded.public_key,
			digest = excluded.digest, expires_at = excluded.expires_at, poll_digest = NULL, receipt_until = NULL
	`, mac, key, digest[:], registrationDeadline(expires)); err != nil {
		return err
	}
	return tx.Commit()
}

const checkEnrollment = `SELECT 1 FROM enrollment_invites
	WHERE mac = ? AND public_key = ? AND digest = ? AND poll_digest IS NULL AND expires_at > ?
	AND NOT EXISTS(SELECT 1 FROM devices WHERE mac = ? OR public_key = ?)`

func (s *Store) AuthorizeEnrollment(ctx context.Context, mac, key string, digest [32]byte, now time.Time) error {
	return requireEnrollment(s.db.QueryRowContext(ctx, checkEnrollment,
		mac, key, digest[:], registrationDeadline(now), mac, key))
}

func requireEnrollment(row *sql.Row) error {
	var exists int
	err := row.Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	return err
}

// SubmitEnrollment claims an invite and persists the new device and a retryable
// receipt in one transaction. Proof has already been checked by the handler.
func (s *Store) SubmitEnrollment(ctx context.Context, mac, key string, digest, poll [32]byte, now time.Time) (RegistrationResult, error) {
	if poll == ([32]byte{}) || poll == digest {
		return RegistrationResult{}, ErrUnauthorized
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RegistrationResult{}, err
	}
	defer tx.Rollback()
	if err := requireEnrollment(tx.QueryRowContext(ctx, checkEnrollment,
		mac, key, digest[:], registrationDeadline(now), mac, key)); err != nil {
		return RegistrationResult{}, err
	}
	device, err := s.registerNewDevice(ctx, tx, mac, key, now)
	if err != nil {
		return RegistrationResult{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enrollment_invites SET poll_digest = ?, receipt_until = ? WHERE mac = ?`,
		poll[:], registrationDeadline(now.Add(registrationTTL)), mac); err != nil {
		return RegistrationResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return RegistrationResult{}, err
	}
	return registeredResult(device.Address), nil
}

func (s *Store) EnrollmentStatus(ctx context.Context, poll [32]byte, now time.Time) (RegistrationResult, error) {
	var offset int
	err := s.db.QueryRowContext(ctx, `SELECT d.address_offset
		FROM enrollment_invites AS e JOIN devices AS d ON e.mac = d.mac AND e.public_key = d.public_key
		WHERE e.poll_digest = ? AND e.receipt_until > ?`, poll[:], registrationDeadline(now)).Scan(&offset)
	if errors.Is(err, sql.ErrNoRows) {
		return RegistrationResult{}, ErrNotFound
	}
	if err != nil {
		return RegistrationResult{}, err
	}
	return registeredResult(vpnAddress(offset)), nil
}

// EnrollmentPeers limits automatic additions to enrolled devices. For approved
// discovery requests, historical keys identify peers that may be replaced at
// the same address, including after deletion and address reuse.
func (s *Store) EnrollmentPeers(ctx context.Context) ([]WireGuardPeer, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.address_offset, d.public_key, d.blocked,
			CASE WHEN r.id IS NULL THEN '[]' ELSE
				(SELECT json_group_array(public_key ORDER BY public_key) FROM (
					SELECT previous_public_key AS public_key FROM discovery_peer_replacements
					WHERE mac = d.mac AND previous_public_key <> d.public_key
					UNION
					SELECT public_key FROM released_wireguard_peers
					WHERE address_offset = d.address_offset AND public_key <> d.public_key
				)) END
		FROM devices AS d LEFT JOIN discovery_requests AS r
			ON r.mac = d.mac AND r.public_key = d.public_key AND r.approved = 1
		WHERE EXISTS(SELECT 1 FROM enrollment_invites AS e
			WHERE e.mac = d.mac AND e.public_key = d.public_key AND e.poll_digest IS NOT NULL)
		OR r.id IS NOT NULL
		ORDER BY d.address_offset`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var peers []WireGuardPeer
	for rows.Next() {
		var offset int
		var peer WireGuardPeer
		var lineage string
		if err := rows.Scan(&offset, &peer.PublicKey, &peer.Blocked, &lineage); err != nil {
			return nil, err
		}
		if lineage != "[]" {
			if err := json.Unmarshal([]byte(lineage), &peer.PreviousPublicKeys); err != nil {
				return nil, err
			}
		}
		peer.Address = vpnAddress(offset)
		peers = append(peers, peer)
	}
	return peers, rows.Err()
}
