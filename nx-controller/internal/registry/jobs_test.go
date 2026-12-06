package registry

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func testWireGuardDevice(t *testing.T, ctx context.Context, store *Store, index int) Device {
	t.Helper()
	mac := testMAC(index)
	device, err := store.RegisterVerified(ctx, mac, testKey(mac), registrationTime)
	if err != nil {
		t.Fatal(err)
	}
	return device
}

func testWireGuardRequest(id string, mode WireGuardJobMode, devices ...Device) WireGuardJobRequest {
	request := WireGuardJobRequest{
		ID: id, Mode: mode,
		Payload: WireGuardJobPayload{Endpoint: "192.0.2.10:51820", ServerPublicKey: testKey("job server")},
	}
	for _, device := range devices {
		request.Targets = append(request.Targets, WireGuardTargetSpec{MAC: device.MAC, ExpectedVersion: device.ConfigVersion})
	}
	return request
}

func testWireGuardReceipt(delivery WireGuardDelivery, device Device) WireGuardJobReceipt {
	return WireGuardJobReceipt{JobID: delivery.JobID, MAC: device.MAC, PublicKey: device.PublicKey, Attempt: delivery.Attempt}
}

func TestWireGuardJobAtomicEnqueueAndReplay(t *testing.T) {
	ctx := testContext(t)
	store := openTestRegistry(t, ctx, filepath.Join(t.TempDir(), "jobs.db"))
	a := testWireGuardDevice(t, ctx, store, 42)
	b := testWireGuardDevice(t, ctx, store, 50)

	original := testWireGuardRequest("job-1", WireGuardSerial, b, a)
	job, err := store.EnqueueWireGuardJob(ctx, original, registrationTime)
	if err != nil || len(job.Targets) != 2 || job.Targets[0].MAC != a.MAC || job.Targets[1].MAC != b.MAC {
		t.Fatalf("enqueue: %+v, %v", job, err)
	}
	retry := original
	retry.Targets = slices.Clone(original.Targets)
	slices.Reverse(retry.Targets)
	retry.Targets[0].MAC = strings.ToUpper(retry.Targets[0].MAC)
	replayed, err := store.EnqueueWireGuardJob(ctx, retry, registrationTime.Add(time.Minute))
	if err != nil || !replayed.CreatedAt.Equal(job.CreatedAt) || !slices.Equal(replayed.Targets, job.Targets) {
		t.Fatalf("idempotent enqueue: %+v, %v", replayed, err)
	}
	retry.Payload.Endpoint = "192.0.2.11:51820"
	if _, err := store.EnqueueWireGuardJob(ctx, retry, registrationTime); !errors.Is(err, ErrWireGuardJobIDConflict) {
		t.Fatalf("reused job ID error = %v", err)
	}

	stale := testWireGuardRequest("stale", WireGuardParallel, a, b)
	stale.Targets[1].ExpectedVersion++
	if _, err := store.EnqueueWireGuardJob(ctx, stale, registrationTime); !errors.Is(err, ErrWireGuardJobVersion) {
		t.Fatalf("stale config enqueue = %v", err)
	}
	if _, err := store.GetWireGuardJob(ctx, stale.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("partial job not rolled back: %v", err)
	}
	job, err = store.GetWireGuardJob(ctx, original.ID)
	if err != nil || job.Targets[0].State != WireGuardPending || job.Targets[1].State != WireGuardPending {
		t.Fatalf("older pending targets affected by failed enqueue: %+v, %v", job, err)
	}

	missing := testWireGuardRequest("missing", WireGuardParallel, a)
	missing.Targets = append(missing.Targets, WireGuardTargetSpec{MAC: testMAC(99), ExpectedVersion: 1})
	if _, err := store.EnqueueWireGuardJob(ctx, missing, registrationTime); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unregistered device error = %v", err)
	}
	invalid := testWireGuardRequest("invalid", WireGuardParallel, a, a)
	if _, err := store.EnqueueWireGuardJob(ctx, invalid, registrationTime); !errors.Is(err, ErrInvalidWireGuardJob) {
		t.Fatalf("duplicate target error = %v", err)
	}
	invalid.Targets = invalid.Targets[:1]
	invalid.Payload.Endpoint = "10.250.0.42:51820"
	if _, err := store.EnqueueWireGuardJob(ctx, invalid, registrationTime); !errors.Is(err, ErrInvalidWireGuardJob) {
		t.Fatalf("service overlay endpoint error = %v", err)
	}
}

func TestWireGuardSerialJobSurvivesRestartAndRollsBackOnDeadline(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "jobs.db")
	store := openTestRegistry(t, ctx, path)
	offline := testWireGuardDevice(t, ctx, store, 1)
	reachable := testWireGuardDevice(t, ctx, store, 2)
	waiting := testWireGuardDevice(t, ctx, store, 3)
	request := testWireGuardRequest("serial", WireGuardSerial, offline, reachable, waiting)
	if _, err := store.EnqueueWireGuardJob(ctx, request, registrationTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimWireGuardJobFrom(ctx, reachable.MAC, reachable.PublicKey, offline.Address, registrationTime); !errors.Is(err, ErrWireGuardJobIdentity) {
		t.Fatalf("claim from wrong service address: %v", err)
	}
	issued, err := store.ClaimWireGuardJobFrom(ctx, reachable.MAC, reachable.PublicKey, reachable.Address, registrationTime)
	if err != nil || issued.State != WireGuardIssued || issued.Payload == nil || *issued.Payload != request.Payload ||
		issued.CandidateVersion != reachable.ConfigVersion+1 || issued.RollbackAt == nil ||
		!issued.RollbackAt.Equal(registrationTime.Add(180*time.Second)) {
		t.Fatalf("first delivery: %+v, %v", issued, err)
	}
	if _, err := store.ClaimWireGuardJob(ctx, offline.MAC, testKey("other identity"), registrationTime); !errors.Is(err, ErrWireGuardJobIdentity) {
		t.Fatalf("claim with wrong identity = %v", err)
	}
	if _, err := store.ClaimWireGuardJob(ctx, offline.MAC, offline.PublicKey, registrationTime); !errors.Is(err, ErrNoWireGuardJob) {
		t.Fatalf("claim while serial job active = %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTestRegistry(t, ctx, path)
	retry, err := store.ClaimWireGuardJob(ctx, reachable.MAC, reachable.PublicKey, registrationTime.Add(time.Minute))
	if err != nil || retry.Attempt != issued.Attempt || retry.RollbackAt == nil || !retry.RollbackAt.Equal(*issued.RollbackAt) {
		t.Fatalf("delivery retried after reopen: %+v, %v", retry, err)
	}
	if changed, err := store.ExpireWireGuardJobs(ctx, issued.RollbackAt.Add(-time.Millisecond)); changed != 0 || err != nil {
		t.Fatalf("premature expiry: %d, %v", changed, err)
	}
	if changed, err := store.ExpireWireGuardJobs(ctx, *issued.RollbackAt); changed != 1 || err != nil {
		t.Fatalf("expiry at deadline: %d, %v", changed, err)
	}
	retry, err = store.ClaimWireGuardJob(ctx, reachable.MAC, reachable.PublicKey, *issued.RollbackAt)
	if err != nil || retry.State != WireGuardRollbackDue || retry.Payload != nil || retry.Attempt != issued.Attempt {
		t.Fatalf("rollback delivery: %+v, %v", retry, err)
	}
	if _, err := store.ClaimWireGuardJob(ctx, offline.MAC, offline.PublicKey, *issued.RollbackAt); !errors.Is(err, ErrNoWireGuardJob) {
		t.Fatalf("serial slot released before rollback: %v", err)
	}
	receipt := testWireGuardReceipt(issued, reachable)
	if target, err := store.ConfirmWireGuardJob(ctx, receipt, *issued.RollbackAt); !errors.Is(err, ErrWireGuardRollbackRequired) || target.State != WireGuardRollbackDue {
		t.Fatalf("late success: %+v, %v", target, err)
	}
	if want, err := store.RollbackWireGuardJob(ctx, receipt, *issued.RollbackAt); err != nil || want.State != WireGuardRolledBack {
		t.Fatalf("rollback acknowledgement: %+v, %v", want, err)
	}
	if want, err := store.RollbackWireGuardJob(ctx, receipt, *issued.RollbackAt); err != nil || want.State != WireGuardRolledBack {
		t.Fatalf("replayed rollback acknowledgement: %+v, %v", want, err)
	}
	next, err := store.ClaimWireGuardJob(ctx, offline.MAC, offline.PublicKey, *issued.RollbackAt)
	if err != nil || next.JobID != request.ID || next.State != WireGuardIssued {
		t.Fatalf("queued offline device delivery: %+v, %v", next, err)
	}
	confirmation := testWireGuardReceipt(next, offline)
	if _, err := store.ConfirmWireGuardJob(ctx, confirmation, *issued.RollbackAt); !errors.Is(err, ErrWireGuardJobState) {
		t.Fatalf("confirmation without permission: %v", err)
	}
	wrong := confirmation
	wrong.PublicKey = reachable.PublicKey
	if _, err := store.PermitWireGuardCommit(ctx, wrong, *issued.RollbackAt); !errors.Is(err, ErrWireGuardJobIdentity) {
		t.Fatalf("commit permitted for wrong identity: %v", err)
	}
	wrong = confirmation
	wrong.Address = reachable.Address
	if _, err := store.PermitWireGuardCommit(ctx, wrong, *issued.RollbackAt); !errors.Is(err, ErrWireGuardJobIdentity) {
		t.Fatalf("commit permitted from wrong service address: %v", err)
	}
	confirmation.Address = offline.Address
	for range 2 {
		if target, err := store.PermitWireGuardCommit(ctx, confirmation, *issued.RollbackAt); err != nil ||
			target.State != WireGuardCommitOffered || target.RollbackAt == nil || !target.RollbackAt.Equal(*next.RollbackAt) {
			t.Fatalf("commit permit: %+v, %v", target, err)
		}
	}
	device, err := store.DeviceByMAC(ctx, offline.MAC)
	if err != nil || device.ConfigVersion != offline.ConfigVersion {
		t.Fatalf("permit advanced the version: %+v, %v", device, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTestRegistry(t, ctx, path)
	if changed, err := store.ExpireWireGuardJobs(ctx, *next.RollbackAt); changed != 0 || err != nil {
		t.Fatalf("offered commit expired before final receipt: %d, %v", changed, err)
	}
	replayed, err := store.ClaimWireGuardJob(ctx, offline.MAC, offline.PublicKey, *next.RollbackAt)
	if err != nil || replayed.State != WireGuardCommitOffered || replayed.Attempt != next.Attempt || replayed.Payload != nil {
		t.Fatalf("durable offered commit was not preserved: %+v, %v", replayed, err)
	}
	if _, err := store.ClaimWireGuardJob(ctx, waiting.MAC, waiting.PublicKey, *next.RollbackAt); !errors.Is(err, ErrNoWireGuardJob) {
		t.Fatalf("serial slot released before offered commit was reconciled: %v", err)
	}
	if err := store.SetDeviceBlocked(ctx, offline.MAC, true); err != nil {
		t.Fatal(err)
	}
	if target, err := store.PermitWireGuardCommit(ctx, confirmation, *next.RollbackAt); !errors.Is(err, ErrWireGuardRollbackRequired) ||
		target.State != WireGuardCommitOffered {
		t.Fatalf("expired offer was revoked or returned as usable: %+v, %v", target, err)
	}
	for range 2 {
		if target, err := store.ConfirmWireGuardJob(ctx, confirmation, next.RollbackAt.Add(time.Minute)); err != nil || target.State != WireGuardConfirmed {
			t.Fatalf("late durable configuration acknowledgement: %+v, %v", target, err)
		}
	}
	device, err = store.DeviceByMAC(ctx, offline.MAC)
	if err != nil || device.ConfigVersion != offline.ConfigVersion+1 {
		t.Fatalf("version changed more or less than once: %+v, %v", device, err)
	}
	device, err = store.DeviceByMAC(ctx, reachable.MAC)
	if err != nil || device.ConfigVersion != reachable.ConfigVersion {
		t.Fatalf("rollback bumped config version: %+v, %v", device, err)
	}
	if next, err := store.ClaimWireGuardJob(ctx, waiting.MAC, waiting.PublicKey, *next.RollbackAt); err != nil || next.State != WireGuardIssued {
		t.Fatalf("serial slot not released on final acknowledgement: %+v, %v", next, err)
	}
}

func TestWireGuardParallelClaimsAndCancellation(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "jobs.db")
	store := openTestRegistry(t, ctx, path)
	second := openTestRegistry(t, ctx, path)
	a := testWireGuardDevice(t, ctx, store, 1)
	b := testWireGuardDevice(t, ctx, store, 2)
	c := testWireGuardDevice(t, ctx, store, 3)
	request := testWireGuardRequest("parallel", WireGuardParallel, a, b, c)
	if _, err := store.EnqueueWireGuardJob(ctx, request, registrationTime); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	issued := make([]WireGuardDelivery, 3)
	failures := make([]error, len(issued))
	for i, device := range []Device{a, b, a} {
		workers.Go(func() {
			handle := store
			if i != 0 {
				handle = second
			}
			issued[i], failures[i] = handle.ClaimWireGuardJob(ctx, device.MAC, device.PublicKey, registrationTime)
		})
	}
	workers.Wait()
	for i, err := range failures {
		if err != nil || issued[i].State != WireGuardIssued {
			t.Fatalf("parallel delivery %d: %+v, %v", i, issued[i], err)
		}
	}
	if issued[0].Attempt != issued[2].Attempt || issued[0].Attempt == issued[1].Attempt {
		t.Fatalf("unexpected attempt ownership: %+v", issued)
	}
	receipt := testWireGuardReceipt(issued[0], a)
	if _, err := store.PermitWireGuardCommit(ctx, receipt, registrationTime); err != nil {
		t.Fatal(err)
	}
	job, err := store.CancelWireGuardJob(ctx, request.ID)
	if err != nil || job.Targets[0].State != WireGuardCommitOffered || job.Targets[1].State != WireGuardIssued || job.Targets[2].State != WireGuardCancelled {
		t.Fatalf("cancel changed active attempts: %+v, %v", job, err)
	}
	if _, err := store.ClaimWireGuardJob(ctx, c.MAC, c.PublicKey, registrationTime); !errors.Is(err, ErrNoWireGuardJob) {
		t.Fatalf("cancelled device could claim: %v", err)
	}
	for range 2 {
		if target, err := store.RollbackWireGuardJob(ctx, receipt, issued[0].RollbackAt.Add(time.Minute)); err != nil ||
			target.State != WireGuardRolledBack {
			t.Fatalf("durable rollback after offer: %+v, %v", target, err)
		}
	}
}

func TestWireGuardJobSupersededOnNewVersionOrIdentityChange(t *testing.T) {
	ctx := testContext(t)
	store := openTestRegistry(t, ctx, filepath.Join(t.TempDir(), "jobs.db"))
	device := testWireGuardDevice(t, ctx, store, 12)
	first := testWireGuardRequest("old", WireGuardSerial, device)
	latest := testWireGuardRequest("new", WireGuardSerial, device)
	for _, request := range []WireGuardJobRequest{first, latest} {
		if _, err := store.EnqueueWireGuardJob(ctx, request, registrationTime); err != nil {
			t.Fatal(err)
		}
	}
	if job, err := store.GetWireGuardJob(ctx, first.ID); err != nil || job.Targets[0].State != WireGuardSuperseded {
		t.Fatalf("older pending job: %+v, %v", job, err)
	}
	delivery, err := store.ClaimWireGuardJob(ctx, device.MAC, device.PublicKey, registrationTime)
	if err != nil || delivery.JobID != latest.ID {
		t.Fatalf("latest delivery: %+v, %v", delivery, err)
	}
	pending := testWireGuardRequest("pending", WireGuardParallel, device)
	if _, err := store.EnqueueWireGuardJob(ctx, pending, registrationTime); err != nil {
		t.Fatal(err)
	}
	receipt := testWireGuardReceipt(delivery, device)
	if _, err := store.PermitWireGuardCommit(ctx, receipt, registrationTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ConfirmWireGuardJob(ctx, receipt, registrationTime); err != nil {
		t.Fatal(err)
	}
	if job, err := store.GetWireGuardJob(ctx, pending.ID); err != nil || job.Targets[0].State != WireGuardSuperseded {
		t.Fatalf("pending task with stale device version: %+v, %v", job, err)
	}
	device, err = store.DeviceByMAC(ctx, device.MAC)
	if err != nil {
		t.Fatal(err)
	}
	blocked := testWireGuardRequest("blocked", WireGuardSerial, device)
	if _, err := store.EnqueueWireGuardJob(ctx, blocked, registrationTime); err != nil {
		t.Fatal(err)
	}
	delivery, err = store.ClaimWireGuardJob(ctx, device.MAC, device.PublicKey, registrationTime)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceBlocked(ctx, device.MAC, true); err != nil {
		t.Fatal(err)
	}
	if result, err := store.PermitWireGuardCommit(ctx, testWireGuardReceipt(delivery, device), registrationTime); !errors.Is(err, ErrWireGuardRollbackRequired) ||
		result.State != WireGuardRollbackDue {
		t.Fatalf("blocked device got a new commit offer: %+v, %v", result, err)
	}
	if _, err := store.RollbackWireGuardJob(ctx, testWireGuardReceipt(delivery, device), registrationTime); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceBlocked(ctx, device.MAC, false); err != nil {
		t.Fatal(err)
	}
	replacement := testWireGuardRequest("removed", WireGuardSerial, device)
	if _, err := store.EnqueueWireGuardJob(ctx, replacement, registrationTime); err != nil {
		t.Fatal(err)
	}
	delivery, err = store.ClaimWireGuardJob(ctx, device.MAC, device.PublicKey, registrationTime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PermitWireGuardCommit(ctx, testWireGuardReceipt(delivery, device), registrationTime); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, device.MAC); err != nil {
		t.Fatal(err)
	}
	readded, err := store.RegisterVerified(ctx, device.MAC, device.PublicKey, registrationTime)
	if err != nil || readded.Address != device.Address {
		t.Fatalf("manual re-registration: %+v, %v", readded, err)
	}
	if job, err := store.GetWireGuardJob(ctx, replacement.ID); err != nil || job.Targets[0].State != WireGuardSuperseded {
		t.Fatalf("history after deleting device: %+v, %v", job, err)
	}
	if _, err := store.ClaimWireGuardJob(ctx, readded.MAC, readded.PublicKey, registrationTime); !errors.Is(err, ErrNoWireGuardJob) {
		t.Fatalf("re-enrolled device resumed old job: %v", err)
	}
	if _, err := store.RollbackWireGuardJob(ctx, testWireGuardReceipt(delivery, device), registrationTime); !errors.Is(err, ErrWireGuardJobState) {
		t.Fatalf("superseded attempt accepted a rollback: %v", err)
	}
}
