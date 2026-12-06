package registry

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"nx-controller/internal/wgconfig"
)

var (
	ErrInvalidWireGuardJob       = errors.New("invalid WireGuard job")
	ErrWireGuardJobIDConflict    = errors.New("WireGuard job ID already has a different request")
	ErrWireGuardJobVersion       = errors.New("WireGuard job configuration version is stale")
	ErrWireGuardJobState         = errors.New("WireGuard job target state or attempt does not match")
	ErrNoWireGuardJob            = errors.New("no WireGuard job available")
	ErrWireGuardRollbackRequired = errors.New("WireGuard job must be rolled back")
	ErrWireGuardJobIdentity      = errors.New("WireGuard job device identity no longer matches")
)

type WireGuardJobMode string

const (
	WireGuardParallel WireGuardJobMode = "parallel"
	WireGuardSerial   WireGuardJobMode = "serial"
)

type WireGuardJobState string

const (
	WireGuardPending       WireGuardJobState = "pending"
	WireGuardIssued        WireGuardJobState = "issued"
	WireGuardCommitOffered WireGuardJobState = "commit_offered"
	WireGuardRollbackDue   WireGuardJobState = "rollback_due"
	WireGuardConfirmed     WireGuardJobState = "confirmed"
	WireGuardRolledBack    WireGuardJobState = "rolled_back"
	WireGuardCancelled     WireGuardJobState = "cancelled"
	WireGuardSuperseded    WireGuardJobState = "superseded"

	wireGuardRollbackWindow = 180 * time.Second
)

// WireGuardJobPayload changes only the endpoint and public key of the service
// peer. It carries no local private keys, shell commands or unrelated settings.
type WireGuardJobPayload struct {
	Endpoint        string `json:"endpoint"`
	ServerPublicKey string `json:"server_public_key"`
}

type WireGuardTargetSpec struct {
	MAC             string `json:"mac"`
	ExpectedVersion int    `json:"expected_version"`
}

type WireGuardJobRequest struct {
	ID      string                `json:"id"`
	Mode    WireGuardJobMode      `json:"mode"`
	Payload WireGuardJobPayload   `json:"payload"`
	Targets []WireGuardTargetSpec `json:"targets"`
}

type WireGuardJobTarget struct {
	WireGuardTargetSpec
	State      WireGuardJobState `json:"state"`
	RollbackAt *time.Time        `json:"rollback_at,omitempty"`
}

type WireGuardJob struct {
	ID        string               `json:"id"`
	Mode      WireGuardJobMode     `json:"mode"`
	Payload   WireGuardJobPayload  `json:"payload"`
	CreatedAt time.Time            `json:"created_at"`
	Targets   []WireGuardJobTarget `json:"targets"`
}

type WireGuardDelivery struct {
	WireGuardJobTarget
	JobID            string               `json:"job_id"`
	Attempt          string               `json:"attempt"`
	CandidateVersion int                  `json:"candidate_version"`
	Payload          *WireGuardJobPayload `json:"payload,omitempty"`
}

// WireGuardJobReceipt must come from the authenticated registered device.
type WireGuardJobReceipt struct {
	JobID     string
	MAC       string
	PublicKey string
	Attempt   string
	// Address binds the receipt to the authenticated service connection when set.
	Address string
}

func createWireGuardJobsSchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		CREATE TABLE wireguard_jobs (
			id TEXT PRIMARY KEY NOT NULL CHECK (length(id) BETWEEN 1 AND 64),
			mode TEXT NOT NULL CHECK (mode IN ('parallel', 'serial')),
			payload TEXT NOT NULL CHECK (length(payload) BETWEEN 1 AND 256 AND json_valid(payload)),
			created_at_ms INTEGER NOT NULL
		) STRICT;
		CREATE TABLE wireguard_job_targets (
			job_id TEXT NOT NULL REFERENCES wireguard_jobs(id) ON DELETE CASCADE,
			mac TEXT NOT NULL,
			expected_version INTEGER NOT NULL CHECK (expected_version >= 1),
			state TEXT NOT NULL CHECK (state IN
				('pending', 'issued', 'commit_offered', 'rollback_due', 'confirmed', 'rolled_back', 'cancelled', 'superseded')),
			attempt TEXT,
			rollback_at_ms INTEGER,
			PRIMARY KEY (job_id, mac),
			CHECK ((attempt IS NULL AND rollback_at_ms IS NULL AND state IN ('pending', 'cancelled', 'superseded'))
				OR (attempt IS NOT NULL AND length(attempt) = 32 AND rollback_at_ms IS NOT NULL
					AND state IN ('issued', 'commit_offered', 'rollback_due', 'confirmed', 'rolled_back', 'superseded')))
		) STRICT;
		CREATE UNIQUE INDEX wireguard_job_pending_mac ON wireguard_job_targets(mac) WHERE state = 'pending';
		CREATE UNIQUE INDEX wireguard_job_active_mac ON wireguard_job_targets(mac)
			WHERE state IN ('issued', 'commit_offered', 'rollback_due');
		CREATE INDEX wireguard_job_target_state ON wireguard_job_targets(job_id, state);

		-- Keep the targets as history without giving a re-registered MAC an old job.
		CREATE TRIGGER wireguard_jobs_device_deleted AFTER DELETE ON devices
		BEGIN
			UPDATE wireguard_job_targets SET state = 'superseded'
				WHERE mac = OLD.mac AND state IN ('pending', 'issued', 'commit_offered', 'rollback_due');
		END;
		CREATE TRIGGER wireguard_jobs_device_replaced AFTER UPDATE OF public_key, address_offset ON devices
		WHEN OLD.public_key <> NEW.public_key OR OLD.address_offset <> NEW.address_offset
		BEGIN
			UPDATE wireguard_job_targets SET state = 'superseded'
				WHERE mac = OLD.mac AND state IN ('pending', 'issued', 'commit_offered', 'rollback_due');
		END;
		CREATE TRIGGER wireguard_jobs_version_changed AFTER UPDATE OF config_version ON devices
		WHEN OLD.config_version <> NEW.config_version
		BEGIN
			UPDATE wireguard_job_targets SET state = CASE state WHEN 'pending' THEN 'superseded' ELSE 'rollback_due' END
				WHERE mac = NEW.mac AND expected_version <> NEW.config_version AND state IN ('pending', 'issued');
		END;
		CREATE TRIGGER wireguard_jobs_device_blocked AFTER UPDATE OF blocked ON devices
		WHEN OLD.blocked = 0 AND NEW.blocked = 1
		BEGIN
			UPDATE wireguard_job_targets SET state = 'rollback_due' WHERE mac = NEW.mac AND state = 'issued';
		END;
		PRAGMA user_version = 4;
	`)
	return err
}

func validWireGuardJobID(id string) bool {
	if len(id) == 0 || len(id) > 64 || id == "." || id == ".." {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func normalizeWireGuardJob(request WireGuardJobRequest) ([]WireGuardTargetSpec, error) {
	if !validWireGuardJobID(request.ID) || (request.Mode != WireGuardSerial && request.Mode != WireGuardParallel) ||
		len(request.Targets) == 0 || len(request.Targets) > maxDevices {
		return nil, ErrInvalidWireGuardJob
	}
	if _, err := wgconfig.ParseEndpoint(request.Payload.Endpoint); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidWireGuardJob, err)
	}
	if err := validatePublicKey(request.Payload.ServerPublicKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidWireGuardJob, err)
	}
	targets := make([]WireGuardTargetSpec, 0, len(request.Targets))
	seen := make(map[string]bool, len(request.Targets))
	for _, target := range request.Targets {
		mac, err := canonicalMAC(target.MAC)
		if err != nil || seen[mac] || target.ExpectedVersion < 1 || target.ExpectedVersion == math.MaxInt {
			return nil, ErrInvalidWireGuardJob
		}
		seen[mac] = true
		targets = append(targets, WireGuardTargetSpec{MAC: mac, ExpectedVersion: target.ExpectedVersion})
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].MAC < targets[j].MAC })
	return targets, nil
}

// EnqueueWireGuardJob validates every target and inserts the batch atomically.
// The same ID and request return the original job, even after its targets run.
func (s *Store) EnqueueWireGuardJob(ctx context.Context, request WireGuardJobRequest, now time.Time) (WireGuardJob, error) {
	targets, err := normalizeWireGuardJob(request)
	if err != nil || now.IsZero() {
		if err == nil {
			err = ErrInvalidWireGuardJob
		}
		return WireGuardJob{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WireGuardJob{}, err
	}
	defer tx.Rollback()
	existing, err := getWireGuardJob(ctx, tx, request.ID)
	switch {
	case err == nil:
		if existing.Mode != request.Mode || existing.Payload != request.Payload || len(existing.Targets) != len(targets) {
			return WireGuardJob{}, ErrWireGuardJobIDConflict
		}
		for i, target := range existing.Targets {
			if target.WireGuardTargetSpec != targets[i] {
				return WireGuardJob{}, ErrWireGuardJobIDConflict
			}
		}
		return existing, nil
	case !errors.Is(err, ErrNotFound):
		return WireGuardJob{}, err
	}

	payload, err := json.Marshal(request.Payload)
	if err != nil {
		return WireGuardJob{}, err
	}
	createdAt := now.UnixMilli()
	if _, err := tx.ExecContext(ctx, `INSERT INTO wireguard_jobs (id, mode, payload, created_at_ms) VALUES (?, ?, ?, ?)`,
		request.ID, request.Mode, string(payload), createdAt); err != nil {
		return WireGuardJob{}, err
	}
	job := WireGuardJob{ID: request.ID, Mode: request.Mode, Payload: request.Payload, CreatedAt: time.UnixMilli(createdAt).UTC(),
		Targets: make([]WireGuardJobTarget, 0, len(targets))}
	macs := make([]string, 0, len(targets))
	for _, target := range targets {
		device, err := scanDevice(tx.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM devices WHERE mac = ?", target.MAC))
		if err != nil {
			return WireGuardJob{}, fmt.Errorf("%s: %w", target.MAC, err)
		}
		if device.ConfigVersion != target.ExpectedVersion {
			return WireGuardJob{}, fmt.Errorf("%s: %w", target.MAC, ErrWireGuardJobVersion)
		}
		if device.PublicKey == request.Payload.ServerPublicKey {
			return WireGuardJob{}, fmt.Errorf("%s: %w: peer key matches the device key", target.MAC, ErrInvalidWireGuardJob)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE wireguard_job_targets SET state = 'superseded' WHERE mac = ? AND state = 'pending'`, target.MAC); err != nil {
			return WireGuardJob{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO wireguard_job_targets (job_id, mac, expected_version, state) VALUES (?, ?, ?, 'pending')`,
			request.ID, target.MAC, target.ExpectedVersion); err != nil {
			return WireGuardJob{}, err
		}
		job.Targets = append(job.Targets, WireGuardJobTarget{WireGuardTargetSpec: target, State: WireGuardPending})
		macs = append(macs, target.MAC)
	}
	if err := recordAdminAction(ctx, tx, "wireguard_job_created", job.ID, macs, now); err != nil {
		return WireGuardJob{}, err
	}
	if err := tx.Commit(); err != nil {
		return WireGuardJob{}, err
	}
	return job, nil
}

func (s *Store) GetWireGuardJob(ctx context.Context, id string) (WireGuardJob, error) {
	if !validWireGuardJobID(id) {
		return WireGuardJob{}, ErrInvalidWireGuardJob
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return WireGuardJob{}, err
	}
	defer tx.Rollback()
	return getWireGuardJob(ctx, tx, id)
}

func getWireGuardJob(ctx context.Context, tx *sql.Tx, id string) (WireGuardJob, error) {
	job := WireGuardJob{ID: id}
	var createdAt int64
	var payload []byte
	err := tx.QueryRowContext(ctx, `SELECT mode, payload, created_at_ms FROM wireguard_jobs WHERE id = ?`, id).
		Scan(&job.Mode, &payload, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return WireGuardJob{}, ErrNotFound
	}
	if err != nil {
		return WireGuardJob{}, err
	}
	if err := json.Unmarshal(payload, &job.Payload); err != nil {
		return WireGuardJob{}, err
	}
	job.CreatedAt = time.UnixMilli(createdAt).UTC()
	rows, err := tx.QueryContext(ctx, `
		SELECT mac, expected_version, state, rollback_at_ms FROM wireguard_job_targets WHERE job_id = ? ORDER BY mac`, id)
	if err != nil {
		return WireGuardJob{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var target WireGuardJobTarget
		var deadline sql.NullInt64
		if err := rows.Scan(&target.MAC, &target.ExpectedVersion, &target.State, &deadline); err != nil {
			return WireGuardJob{}, err
		}
		if deadline.Valid {
			at := time.UnixMilli(deadline.Int64).UTC()
			target.RollbackAt = &at
		}
		job.Targets = append(job.Targets, target)
	}
	return job, rows.Err()
}

// CancelWireGuardJob cancels pending targets. Issued targets retain their
// original deadline and require the device to confirm or roll back.
func (s *Store) CancelWireGuardJob(ctx context.Context, id string) (WireGuardJob, error) {
	if !validWireGuardJobID(id) {
		return WireGuardJob{}, ErrInvalidWireGuardJob
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WireGuardJob{}, err
	}
	defer tx.Rollback()
	changed, err := cancelWireGuardTargets(ctx, tx, id)
	if err != nil {
		return WireGuardJob{}, err
	}
	job, err := getWireGuardJob(ctx, tx, id)
	if err != nil {
		return WireGuardJob{}, err
	}
	if len(changed) != 0 {
		if err := recordAdminAction(ctx, tx, "wireguard_job_cancelled", id, changed, time.Now()); err != nil {
			return WireGuardJob{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return WireGuardJob{}, err
	}
	return job, nil
}

func cancelWireGuardTargets(ctx context.Context, tx *sql.Tx, id string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `UPDATE wireguard_job_targets SET state = 'cancelled'
		WHERE job_id = ? AND state = 'pending' RETURNING mac`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var macs []string
	for rows.Next() {
		var mac string
		if err := rows.Scan(&mac); err != nil {
			return nil, err
		}
		macs = append(macs, mac)
	}
	sort.Strings(macs)
	return macs, rows.Err()
}

// ExpireWireGuardJobs marks expired attempts that have no commit permit.
// Offered commits keep their slot until the authenticated device reports
// the durable outcome. Time alone cannot establish what the device saved.
func (s *Store) ExpireWireGuardJobs(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		return 0, ErrInvalidWireGuardJob
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE wireguard_job_targets SET state = 'rollback_due' WHERE state = 'issued' AND rollback_at_ms <= ?`, now.UnixMilli())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// ClaimWireGuardJob atomically delivers the next job for a reachable device.
// The caller authenticates the device, then this method rechecks its key.
// Retrying returns the same active attempt with the original deadline.
func (s *Store) ClaimWireGuardJob(ctx context.Context, mac, publicKey string, now time.Time) (WireGuardDelivery, error) {
	return s.claimJobForDevice(ctx, mac, publicKey, "", now)
}

// ClaimWireGuardJobFrom also requires the service source address to match the
// registry in the same transaction that issues the attempt.
func (s *Store) ClaimWireGuardJobFrom(ctx context.Context, mac, publicKey, address string, now time.Time) (WireGuardDelivery, error) {
	if address == "" {
		return WireGuardDelivery{}, ErrWireGuardJobIdentity
	}
	return s.claimJobForDevice(ctx, mac, publicKey, address, now)
}

func (s *Store) claimJobForDevice(ctx context.Context, mac, publicKey, address string, now time.Time) (WireGuardDelivery, error) {
	mac, err := canonicalMAC(mac)
	if err != nil {
		return WireGuardDelivery{}, err
	}
	if now.IsZero() {
		return WireGuardDelivery{}, ErrInvalidWireGuardJob
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WireGuardDelivery{}, err
	}
	defer tx.Rollback()
	device, err := checkWireGuardJobDevice(ctx, tx, mac, publicKey, address)
	if err != nil {
		return WireGuardDelivery{}, err
	}
	delivery, err := claimWireGuardJob(ctx, tx, device, now)
	if err != nil {
		return WireGuardDelivery{}, err
	}
	if err := tx.Commit(); err != nil {
		return WireGuardDelivery{}, err
	}
	return delivery, nil
}

func checkWireGuardJobDevice(ctx context.Context, tx *sql.Tx, mac, publicKey, address string) (Device, error) {
	device, err := scanDevice(tx.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM devices WHERE mac = ?", mac))
	if err != nil {
		return Device{}, err
	}
	if device.PublicKey != publicKey || (address != "" && device.Address != address) {
		return Device{}, ErrWireGuardJobIdentity
	}
	return device, nil
}

func claimWireGuardJob(ctx context.Context, tx *sql.Tx, device Device, now time.Time) (WireGuardDelivery, error) {
	var delivery WireGuardDelivery
	var deadline int64
	var payload []byte
	delivery.MAC = device.MAC
	err := tx.QueryRowContext(ctx, `
		SELECT t.job_id, t.expected_version, t.state, t.attempt, t.rollback_at_ms, j.payload
		FROM wireguard_job_targets t JOIN wireguard_jobs j ON j.id = t.job_id
		WHERE t.mac = ? AND t.state IN ('issued', 'commit_offered', 'rollback_due')`, device.MAC).
		Scan(&delivery.JobID, &delivery.ExpectedVersion, &delivery.State, &delivery.Attempt, &deadline, &payload)
	switch {
	case err == nil:
		if delivery.State == WireGuardIssued && (now.UnixMilli() >= deadline || device.Blocked || device.ConfigVersion != delivery.ExpectedVersion) {
			if err := setWireGuardJobTargetState(ctx, tx, delivery.JobID, delivery.MAC, WireGuardRollbackDue); err != nil {
				return WireGuardDelivery{}, err
			}
			delivery.State = WireGuardRollbackDue
		}
	case !errors.Is(err, sql.ErrNoRows):
		return WireGuardDelivery{}, err
	default:
		if device.Blocked {
			return WireGuardDelivery{}, ErrNoWireGuardJob
		}
		err := tx.QueryRowContext(ctx, `
			SELECT t.job_id, t.expected_version, j.payload
			FROM wireguard_job_targets t JOIN wireguard_jobs j ON j.id = t.job_id
			WHERE t.mac = ? AND t.state = 'pending' AND t.expected_version = ? AND
				(j.mode = 'parallel' OR NOT EXISTS (
					SELECT 1 FROM wireguard_job_targets active
					WHERE active.job_id = t.job_id AND active.state IN ('issued', 'commit_offered', 'rollback_due')
				))`, device.MAC, device.ConfigVersion).Scan(&delivery.JobID, &delivery.ExpectedVersion, &payload)
		if errors.Is(err, sql.ErrNoRows) {
			return WireGuardDelivery{}, ErrNoWireGuardJob
		}
		if err != nil {
			return WireGuardDelivery{}, err
		}
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return WireGuardDelivery{}, err
		}
		delivery.Attempt = hex.EncodeToString(random[:])
		deadline = now.Add(wireGuardRollbackWindow).UnixMilli()
		if _, err := tx.ExecContext(ctx, `UPDATE wireguard_job_targets SET state = 'issued', attempt = ?, rollback_at_ms = ?
			WHERE job_id = ? AND mac = ? AND state = 'pending'`, delivery.Attempt, deadline, delivery.JobID, delivery.MAC); err != nil {
			return WireGuardDelivery{}, err
		}
		delivery.State = WireGuardIssued
	}
	at := time.UnixMilli(deadline).UTC()
	delivery.RollbackAt = &at
	delivery.CandidateVersion = delivery.ExpectedVersion + 1
	if delivery.State == WireGuardIssued {
		delivery.Payload = new(WireGuardJobPayload)
		if err := json.Unmarshal(payload, delivery.Payload); err != nil {
			return WireGuardDelivery{}, err
		}
	}
	return delivery, nil
}

// PermitWireGuardCommit durably authorizes a verified device to save its
// candidate before the original deadline. This does not advance its version.
func (s *Store) PermitWireGuardCommit(ctx context.Context, receipt WireGuardJobReceipt, now time.Time) (WireGuardJobTarget, error) {
	return s.recordWireGuardReceipt(ctx, receipt, now, permitWireGuardCommit)
}

// ConfirmWireGuardJob advances the version after the device reports that it
// durably committed under a permit. The final receipt can arrive after expiry.
func (s *Store) ConfirmWireGuardJob(ctx context.Context, receipt WireGuardJobReceipt, now time.Time) (WireGuardJobTarget, error) {
	return s.recordWireGuardReceipt(ctx, receipt, now, confirmWireGuardCommit)
}

// RollbackWireGuardJob records the authenticated device's completed rollback.
func (s *Store) RollbackWireGuardJob(ctx context.Context, receipt WireGuardJobReceipt, now time.Time) (WireGuardJobTarget, error) {
	return s.recordWireGuardReceipt(ctx, receipt, now, confirmWireGuardRollback)
}

type wireGuardReceiptAction uint8

const (
	permitWireGuardCommit wireGuardReceiptAction = iota
	confirmWireGuardCommit
	confirmWireGuardRollback
)

func (s *Store) recordWireGuardReceipt(ctx context.Context, receipt WireGuardJobReceipt, now time.Time, action wireGuardReceiptAction) (WireGuardJobTarget, error) {
	mac, err := canonicalMAC(receipt.MAC)
	if err != nil {
		return WireGuardJobTarget{}, err
	}
	if !validWireGuardJobID(receipt.JobID) || len(receipt.Attempt) != 32 || now.IsZero() {
		return WireGuardJobTarget{}, ErrInvalidWireGuardJob
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WireGuardJobTarget{}, err
	}
	defer tx.Rollback()
	device, err := checkWireGuardJobDevice(ctx, tx, mac, receipt.PublicKey, receipt.Address)
	if err != nil {
		return WireGuardJobTarget{}, err
	}
	target := WireGuardJobTarget{WireGuardTargetSpec: WireGuardTargetSpec{MAC: mac}}
	var deadline int64
	err = tx.QueryRowContext(ctx, `
		SELECT expected_version, state, rollback_at_ms FROM wireguard_job_targets WHERE job_id = ? AND mac = ? AND attempt = ?`,
		receipt.JobID, mac, receipt.Attempt).Scan(&target.ExpectedVersion, &target.State, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return WireGuardJobTarget{}, ErrWireGuardJobState
	}
	if err != nil {
		return WireGuardJobTarget{}, err
	}
	at := time.UnixMilli(deadline).UTC()
	target.RollbackAt = &at
	next, outcome := wireGuardReceiptState(action, target, device, now)
	if next == target.State {
		return target, outcome
	}
	if err := setWireGuardJobTargetState(ctx, tx, receipt.JobID, mac, next); err != nil {
		return WireGuardJobTarget{}, err
	}
	if next == WireGuardConfirmed {
		// Record the acknowledgement before incrementing the version so the
		// version trigger supersedes other pending work, not this attempt.
		result, err := tx.ExecContext(ctx, `
			UPDATE devices SET config_version = config_version + 1 WHERE mac = ? AND config_version = ?`, mac, target.ExpectedVersion)
		if err != nil {
			return WireGuardJobTarget{}, err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return WireGuardJobTarget{}, err
		}
		if changed != 1 {
			return WireGuardJobTarget{}, ErrWireGuardJobVersion
		}
	}
	if err := tx.Commit(); err != nil {
		return WireGuardJobTarget{}, err
	}
	target.State = next
	return target, outcome
}

func wireGuardReceiptState(action wireGuardReceiptAction, target WireGuardJobTarget, device Device, now time.Time) (WireGuardJobState, error) {
	state := target.State
	switch action {
	case permitWireGuardCommit:
		if state == WireGuardRollbackDue {
			return state, ErrWireGuardRollbackRequired
		}
		if state == WireGuardIssued || state == WireGuardCommitOffered {
			if device.ConfigVersion != target.ExpectedVersion {
				return state, ErrWireGuardJobVersion
			}
			if device.Blocked || now.UnixMilli() >= target.RollbackAt.UnixMilli() {
				if state == WireGuardIssued {
					return WireGuardRollbackDue, ErrWireGuardRollbackRequired
				}
				return state, ErrWireGuardRollbackRequired
			}
			return WireGuardCommitOffered, nil
		}
	case confirmWireGuardCommit:
		switch state {
		case WireGuardConfirmed:
			return state, nil
		case WireGuardRollbackDue:
			return state, ErrWireGuardRollbackRequired
		case WireGuardCommitOffered:
			if device.ConfigVersion != target.ExpectedVersion {
				return state, ErrWireGuardJobVersion
			}
			return WireGuardConfirmed, nil
		}
	case confirmWireGuardRollback:
		switch state {
		case WireGuardIssued, WireGuardCommitOffered, WireGuardRollbackDue:
			return WireGuardRolledBack, nil
		case WireGuardRolledBack:
			return state, nil
		}
	}
	return state, ErrWireGuardJobState
}

func setWireGuardJobTargetState(ctx context.Context, tx *sql.Tx, jobID, mac string, state WireGuardJobState) error {
	_, err := tx.ExecContext(ctx, `UPDATE wireguard_job_targets SET state = ? WHERE job_id = ? AND mac = ?`, state, jobID, mac)
	return err
}
