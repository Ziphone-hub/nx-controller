package registry

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestDiscoveryApprovesOnlyVerifiedCandidateAndRetainsReceipt(t *testing.T) {
	const mac = "02:30:07:5c:87:11"
	path := filepath.Join(t.TempDir(), "registry.db")
	store, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Now().UTC()
	key := testKey("authorized-discovery")
	poll, otherPoll := [32]byte{1}, [32]byte{2}
	request, err := store.SubmitDiscovery(t.Context(), mac, key, poll, now)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := store.SubmitDiscovery(t.Context(), mac, key, poll, now.Add(time.Second))
	if err != nil || duplicate.RequestID != request.RequestID || !duplicate.ExpiresAt.Equal(*request.ExpiresAt) {
		t.Fatalf("retry changed request: %+v, %v", duplicate, err)
	}
	other, err := store.SubmitDiscovery(t.Context(), mac, testKey("another-key"), otherPoll, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveDiscovery(t.Context(), request.RequestID, other.DiscoveryCode, now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("approval with another device code = %v", err)
	}
	ready, err := store.ApproveDiscovery(t.Context(), request.RequestID, request.DiscoveryCode, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveDiscovery(t.Context(), other.RequestID, other.DiscoveryCode, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("competing device approved after the original = %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := store.DiscoveryStatus(t.Context(), poll, now.Add(2*discoveryTTL))
	if err != nil || receipt.Address != ready.Address {
		t.Fatalf("receipt lost after restart: %+v, %v", receipt, err)
	}
	if _, err := store.SubmitDiscovery(t.Context(), mac, key, otherPoll, now.Add(2*discoveryTTL)); !errors.Is(err, ErrPollSecretInUse) {
		t.Fatalf("existing receipt accepted a new polling secret: %v", err)
	}
	expired, err := store.SubmitDiscovery(t.Context(), "02:30:07:5c:87:12", testKey("expired"), [32]byte{3}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveDiscovery(t.Context(), expired.RequestID, expired.DiscoveryCode, now.Add(discoveryTTL)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired request was approved: %v", err)
	}
}

func TestDiscoveryReinstallPreservesMetadataAndRevokesOldIdentity(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "registry.db")
	store := openTestRegistry(t, ctx, path)
	now := registrationTime
	mac := testMAC(1)
	keyA, keyB, keyC := testKey("installed"), testKey("reinstalled"), testKey("reinstalled-again")
	submit := func(key string, poll [32]byte) RegistrationResult {
		t.Helper()
		result, err := store.SubmitDiscovery(ctx, mac, key, poll, now)
		if err != nil || result.Status != RegistrationPending || result.Address != "" {
			t.Fatalf("submit: result=%+v err=%v", result, err)
		}
		return result
	}
	pollA, pollB, pollC := testDigest("poll A"), testDigest("poll B"), testDigest("poll C")
	first := submit(keyA, pollA)
	if _, err := store.AcceptDiscovery(ctx, first.RequestID, true, now); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("first registration accepted as replacement: %v", err)
	}
	ready, err := store.AcceptDiscovery(ctx, first.RequestID, false, now)
	if err != nil || ready.Status != RegistrationRegistered {
		t.Fatalf("first registration: result=%+v err=%v", ready, err)
	}
	group, err := store.CreateGroup(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceGroup(ctx, mac, &group.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.RenameDevice(ctx, mac, "lab Netis"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE devices SET config_version = 7 WHERE mac = ?", mac); err != nil {
		t.Fatal(err)
	}
	device, err := store.DeviceByMAC(ctx, mac)
	if err != nil {
		t.Fatal(err)
	}
	job := testWireGuardRequest("job-before-reinstall", WireGuardParallel, device)
	if _, err := store.EnqueueWireGuardJob(ctx, job, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimWireGuardJob(ctx, mac, keyA, now); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceBlocked(ctx, mac, true); err != nil {
		t.Fatal(err)
	}
	second := submit(keyB, pollB)
	stale := submit(keyC, pollC)
	pending, err := store.PendingDiscoveries(ctx, now)
	if err != nil || len(pending) != 2 || !pending[0].Replacement || !pending[1].Replacement {
		t.Fatalf("replacement candidates = %+v, %v", pending, err)
	}
	peers, err := store.EnrollmentPeers(ctx)
	if err != nil || len(peers) != 1 || peers[0].PublicKey != keyA || len(peers[0].PreviousPublicKeys) != 0 {
		t.Fatalf("pending replacement changed peer: %+v, %v", peers, err)
	}
	if _, err := store.AcceptDiscovery(ctx, second.RequestID, false, now); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("replacement accepted without explicit approval: %v", err)
	}
	if _, err := store.ApproveDiscovery(ctx, second.RequestID, second.DiscoveryCode, now); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("legacy approval replaced a known key: %v", err)
	}
	if _, err := store.AcceptDiscovery(ctx, second.RequestID, true, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AcceptDiscovery(ctx, stale.RequestID, true, now.Add(time.Second)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale competing approval: %v", err)
	}
	if _, err := store.DiscoveryStatus(ctx, pollA, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retired key preserved discovery receipt: %v", err)
	}
	jobAfter, err := store.GetWireGuardJob(ctx, job.ID)
	if err != nil || len(jobAfter.Targets) != 1 || jobAfter.Targets[0].State != WireGuardSuperseded {
		t.Fatalf("old active job survived reinstallation: %+v, %v", jobAfter, err)
	}
	if _, err := store.ClaimWireGuardJob(ctx, mac, keyA, now); !errors.Is(err, ErrWireGuardJobIdentity) {
		t.Fatalf("old key retained job access: %v", err)
	}
	third := submit(keyC, pollC)
	if third.RequestID == stale.RequestID {
		t.Fatal("fresh request reused stale request identity")
	}
	if _, err := store.AcceptDiscovery(ctx, third.RequestID, true, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTestRegistry(t, ctx, path)
	list, err := store.ListDevices(ctx, DeviceListOptions{})
	if err != nil || len(list.Devices) != 1 {
		t.Fatalf("devices after reinstall = %+v, %v", list.Devices, err)
	}
	installed := list.Devices[0]
	if installed.PublicKey != keyC || installed.Name != device.Name || installed.Address != device.Address ||
		installed.GroupID == nil || *installed.GroupID != group.ID || !installed.Blocked ||
		!installed.RegisteredAt.Equal(device.RegisteredAt) || installed.ConfigVersion != 1 {
		t.Fatalf("incorrect device after reinstall: %+v", installed)
	}
	peers, err = store.EnrollmentPeers(ctx)
	if err != nil || len(peers) != 1 || peers[0].PublicKey != keyC ||
		!slices.Contains(peers[0].PreviousPublicKeys, keyA) || !slices.Contains(peers[0].PreviousPublicKeys, keyB) {
		t.Fatalf("reinstall lineage not retained: %+v, %v", peers, err)
	}
	status, err := store.DiscoveryStatus(ctx, pollC, now.Add(3*time.Second))
	if err != nil || status.Status != RegistrationRegistered || status.Address != ready.Address {
		t.Fatalf("reinstall receipt: %+v, %v", status, err)
	}
}

func TestDiscoveryMigrationRetainsPendingLegacyRequests(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "registry.db")
	store := openTestRegistry(t, ctx, path)
	now := registrationTime
	mac, poll := testMAC(1), testDigest("legacy discovery")
	wait, err := store.SubmitDiscovery(ctx, mac, testKey("legacy key"), poll, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `
		DROP TRIGGER record_released_wireguard_peers;
		DROP TABLE released_wireguard_peers;
		DROP TRIGGER discovery_device_deleted;
		DROP TRIGGER discovery_device_changed;
		DROP TABLE discovery_peer_replacements;
		ALTER TABLE discovery_requests DROP COLUMN previous_public_key;
		PRAGMA user_version = 8;
	`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTestRegistry(t, ctx, path)
	requests, err := store.PendingDiscoveries(ctx, now)
	if err != nil || len(requests) != 1 || requests[0].ID != wait.RequestID || requests[0].Replacement {
		t.Fatalf("pending v8 requests lost: %+v, %v", requests, err)
	}
	if _, err := store.AcceptDiscovery(ctx, wait.RequestID, false, now); err != nil {
		t.Fatal(err)
	}
	other := testWireGuardDevice(t, ctx, store, 2)
	if _, err := store.SubmitDiscovery(ctx, mac, other.PublicKey, testDigest("collision"), now); !errors.Is(err, ErrKeyInUse) {
		t.Fatalf("another device's key accepted as replacement: %v", err)
	}
}

func TestDiscoveryReclaimsReleasedPeerAtReusedAddress(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "registry.db")
	store := openTestRegistry(t, ctx, path)
	now := registrationTime
	oldMAC, newMAC := testMAC(1), testMAC(2)
	oldKey, rotatedKey, newKey := testKey("release old"), testKey("release rotated"), testKey("reclaim")
	approve := func(key string, replacement bool) RegistrationResult {
		t.Helper()
		request, err := store.SubmitDiscovery(ctx, oldMAC, key, testDigest(key), now)
		if err != nil {
			t.Fatal(err)
		}
		result, err := store.AcceptDiscovery(ctx, request.RequestID, replacement, now)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	original := approve(oldKey, false)
	approve(rotatedKey, true)
	if _, err := store.db.ExecContext(ctx, `
		DROP TRIGGER record_released_wireguard_peers;
		DROP TABLE released_wireguard_peers;
		PRAGMA user_version = 9;
	`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTestRegistry(t, ctx, path)
	if _, err := store.BulkManageDevices(ctx, "delete", []string{oldMAC, testMAC(99)}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("partially invalid delete: %v", err)
	}
	var released int
	if err := store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM released_wireguard_peers").Scan(&released); err != nil || released != 0 {
		t.Fatalf("rolled-back deletion retained a release: %d, %v", released, err)
	}
	if _, err := store.BulkManageDevices(ctx, "delete", []string{oldMAC}, now); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTestRegistry(t, ctx, path)

	inviteKey, digest := testKey("invite claimant"), testDigest("reused address invite")
	if err := store.IssueEnrollment(ctx, newMAC, inviteKey, digest, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	invited, err := store.SubmitEnrollment(ctx, newMAC, inviteKey, digest, testDigest("invite poll"), now)
	if err != nil || invited.Address != original.Address {
		t.Fatalf("invite did not reuse the address: %+v, %v", invited, err)
	}
	peers, err := store.EnrollmentPeers(ctx)
	if err != nil || len(peers) != 1 || peers[0].PublicKey != inviteKey || len(peers[0].PreviousPublicKeys) != 0 {
		t.Fatalf("an invite inherited permission to replace released keys: %+v, %v", peers, err)
	}
	if err := store.Delete(ctx, newMAC); err != nil {
		t.Fatal(err)
	}

	request, err := store.SubmitDiscovery(ctx, newMAC, newKey, testDigest("release poll"), now)
	if err != nil {
		t.Fatal(err)
	}
	if peers, err := store.EnrollmentPeers(ctx); err != nil || len(peers) != 0 {
		t.Fatalf("an unapproved request changed the peer list: %+v, %v", peers, err)
	}
	result, err := store.AcceptDiscovery(ctx, request.RequestID, false, now)
	if err != nil || result.Address != original.Address {
		t.Fatalf("approved discovery did not reuse the address: %+v, %v", result, err)
	}
	peers, err = store.EnrollmentPeers(ctx)
	if err != nil || len(peers) != 1 || peers[0].PublicKey != newKey || peers[0].Address != original.Address {
		t.Fatalf("reclaimed peer: %+v, %v", peers, err)
	}
	want := []string{oldKey, rotatedKey, inviteKey}
	slices.Sort(want)
	if !slices.Equal(peers[0].PreviousPublicKeys, want) {
		t.Fatalf("reclaimed peer lineage = %v, want %v", peers[0].PreviousPublicKeys, want)
	}
}
