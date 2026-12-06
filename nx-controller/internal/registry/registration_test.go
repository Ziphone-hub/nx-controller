package registry

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testDigest(label string) [32]byte {
	return sha256.Sum256([]byte(label))
}

func TestRegistrationMigratesExistingV1Device(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "registry.sqlite")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE devices (
			mac TEXT PRIMARY KEY NOT NULL,
			public_key TEXT NOT NULL UNIQUE,
			address_offset INTEGER NOT NULL UNIQUE CHECK (address_offset BETWEEN 2 AND 4094),
			name TEXT NOT NULL,
			registered_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			blocked INTEGER NOT NULL DEFAULT 0 CHECK (blocked IN (0, 1)),
			config_version INTEGER NOT NULL DEFAULT 1 CHECK (config_version >= 1)
		) STRICT;
		PRAGMA application_id = 0x4e584354;
		PRAGMA user_version = 1;
	`); err != nil {
		t.Fatal(err)
	}
	mac, key := testMAC(1), testKey("v1 device")
	registeredAt := registrationTime.Format(time.RFC3339Nano)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO devices (mac, public_key, address_offset, name, registered_at, updated_at, blocked, config_version)
		VALUES (?, ?, 254, 'existing name', ?, ?, 1, 4)
	`, mac, key, registeredAt, registeredAt); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store := openTestRegistry(t, ctx, path)
	device, err := store.DeviceByMAC(ctx, mac)
	if err != nil || device.PublicKey != key || device.Address != "10.250.0.254" ||
		device.Name != "existing name" || !device.Blocked || device.ConfigVersion != 4 ||
		!device.RegisteredAt.Equal(registrationTime) {
		t.Fatalf("migrated device: %+v, error %v", device, err)
	}
	var version int
	if err := store.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migrated schema version = %d, error %v", version, err)
	}

	token, poll := testDigest("migrated token"), testDigest("v1 device poll")
	if err := store.SetRegistrationToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	result, err := store.SubmitRegistration(ctx, mac, key, token, poll, registrationTime)
	if err != nil || result.Status != RegistrationRegistered || result.Address != device.Address {
		t.Fatalf("existing v1 registration: %+v, error %v", result, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTestRegistry(t, ctx, path)
	status, err := store.RegistrationStatus(ctx, poll, registrationTime)
	if err != nil || status != result {
		t.Fatalf("receipt after reopen: %+v, error %v; want %+v", status, err, result)
	}
	if err := store.AuthorizeRegistration(ctx, token); err != nil {
		t.Fatalf("token after reopen: %v", err)
	}
}

func TestCompetingRegistrationApprovals(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "registry.sqlite")
	stores := []*Store{openTestRegistry(t, ctx, path), openTestRegistry(t, ctx, path)}
	store := stores[0]
	mac := testMAC(1)
	original, err := store.RegisterVerified(ctx, mac, testKey("old key"), registrationTime)
	if err != nil {
		t.Fatal(err)
	}
	token := testDigest("token")
	if err := store.SetRegistrationToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	keys := []string{testKey("new key first"), testKey("new key second")}
	polls := [][32]byte{testDigest("first poll"), testDigest("second poll")}
	ids := make([]string, len(keys))
	for i, key := range keys {
		request, err := store.SubmitRegistration(ctx, mac, key, token, polls[i], registrationTime)
		if err != nil || request.Status != RegistrationPending || request.RequestID == "" || request.Address != "" {
			t.Fatalf("request %d: %+v, error %v", i, request, err)
		}
		ids[i] = request.RequestID
	}
	requests, err := store.PendingRegistrations(ctx, registrationTime)
	if err != nil || len(requests) != 2 {
		t.Fatalf("pending before approval: %+v, error %v", requests, err)
	}
	type outcome struct {
		index  int
		result RegistrationResult
		err    error
	}
	results := make(chan outcome, len(ids))
	start := make(chan struct{})
	approvedAt := registrationTime.Add(time.Minute)
	for i, id := range ids {
		go func() {
			<-start
			result, err := stores[i].ApproveRegistration(ctx, id, approvedAt)
			results <- outcome{i, result, err}
		}()
	}
	close(start)
	winner := -1
	for range ids {
		approval := <-results
		switch {
		case approval.err == nil:
			if winner != -1 || approval.result.Status != RegistrationRegistered || approval.result.Address != original.Address {
				t.Fatalf("unexpected approval: %+v; previous winner %d", approval, winner)
			}
			winner = approval.index
		case !errors.Is(approval.err, ErrNotFound):
			t.Fatalf("approval failed: %v", approval.err)
		}
	}
	if winner == -1 {
		t.Fatal("neither request was approved")
	}
	updated, err := store.DeviceByMAC(ctx, mac)
	if err != nil || updated.PublicKey != keys[winner] || updated.Address != original.Address ||
		updated.ConfigVersion != original.ConfigVersion+1 || updated.Name != mac+"_04.12.2026_20-15-15" ||
		!updated.UpdatedAt.Equal(approvedAt) || !updated.RegisteredAt.Equal(original.RegisteredAt) {
		t.Fatalf("approved device: %+v, error %v", updated, err)
	}
	if status, err := store.RegistrationStatus(ctx, polls[winner], approvedAt); err != nil ||
		status.Status != RegistrationRegistered || status.Address != original.Address {
		t.Fatalf("winner receipt: %+v, error %v", status, err)
	}
	if _, err := store.RegistrationStatus(ctx, polls[1-winner], approvedAt); !errors.Is(err, ErrNotFound) {
		t.Fatalf("loser receipt: got %v; want ErrNotFound", err)
	}
	if err := store.Delete(ctx, mac); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegistrationStatus(ctx, polls[winner], approvedAt); !errors.Is(err, ErrNotFound) {
		t.Fatalf("receipt after deletion: got %v; want ErrNotFound", err)
	}
}

func TestPendingRegistrationExpiresSevenDaysAfterSubmission(t *testing.T) {
	ctx := testContext(t)
	store := openTestRegistry(t, ctx, filepath.Join(t.TempDir(), "registry.sqlite"))
	now := registrationTime.Add(353 * time.Nanosecond)
	mac, key := testMAC(1), testKey("pending new key")
	token, firstPoll, nextPoll := testDigest("token"), testDigest("first poll"), testDigest("next poll")
	if _, err := store.RegisterVerified(ctx, mac, testKey("original key"), now); err != nil {
		t.Fatal(err)
	}
	if err := store.SetRegistrationToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	wantExpiry := now.Add(7 * 24 * time.Hour)
	request, err := store.SubmitRegistration(ctx, mac, key, token, firstPoll, now)
	if err != nil || request.ExpiresAt == nil || !request.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("pending expiry: %+v, error %v; want %v", request, err, wantExpiry)
	}
	retry, err := store.SubmitRegistration(ctx, mac, key, token, nextPoll, now.Add(time.Hour))
	if err != nil || retry.RequestID != request.RequestID || retry.ExpiresAt == nil || !retry.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("retried request: %+v, error %v; want original ID and expiry", retry, err)
	}
	if _, err := store.RegistrationStatus(ctx, firstPoll, now.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old poll secret: got %v; want ErrNotFound", err)
	}
	if got, err := store.RegistrationStatus(ctx, nextPoll, wantExpiry.Add(-time.Nanosecond)); err != nil || got.Status != RegistrationPending {
		t.Fatalf("poll before expiry: %+v, error %v", got, err)
	}
	if _, err := store.RegistrationStatus(ctx, nextPoll, wantExpiry); !errors.Is(err, ErrNotFound) {
		t.Fatalf("poll at expiry: got %v; want ErrNotFound", err)
	}
	if _, err := store.ApproveRegistration(ctx, request.RequestID, wantExpiry); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approval at expiry: got %v; want ErrNotFound", err)
	}
	if requests, err := store.PendingRegistrations(ctx, wantExpiry); err != nil || len(requests) != 0 {
		t.Fatalf("pending at expiry: %+v, error %v", requests, err)
	}
}

func TestRegistrationPollDigestIsBoundToOneIdentity(t *testing.T) {
	ctx := testContext(t)
	store := openTestRegistry(t, ctx, filepath.Join(t.TempDir(), "registry.sqlite"))
	token, poll := testDigest("token"), testDigest("poll")
	if err := store.SetRegistrationToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	mac, key, newKey := testMAC(1), testKey("first key"), testKey("other key")
	first, err := store.SubmitRegistration(ctx, mac, key, token, poll, registrationTime)
	if err != nil || first.Status != RegistrationRegistered {
		t.Fatalf("registration: %+v, error %v", first, err)
	}
	if _, err := store.SubmitRegistration(ctx, testMAC(2), newKey, token, poll, registrationTime); !errors.Is(err, ErrPollSecretInUse) {
		t.Fatalf("same digest with another MAC: got %v; want ErrPollSecretInUse", err)
	}
	if _, err := store.SubmitRegistration(ctx, mac, newKey, token, poll, registrationTime); !errors.Is(err, ErrPollSecretInUse) {
		t.Fatalf("same digest with another key: got %v; want ErrPollSecretInUse", err)
	}
	requireCount(t, ctx, store, 1)
	retry, err := store.SubmitRegistration(ctx, mac, key, token, poll, registrationTime)
	if err != nil || retry != first {
		t.Fatalf("same digest with original identity: %+v, error %v; want %+v", retry, err, first)
	}
	if got, err := store.RegistrationStatus(ctx, poll, registrationTime); err != nil || got != first {
		t.Fatalf("original poll: %+v, error %v; want %+v", got, err, first)
	}
}
