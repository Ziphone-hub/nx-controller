package registry

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAuditMigrationFromVersion4KeepsQueue(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "registry.sqlite")
	store := openTestRegistry(t, ctx, path)
	device := testWireGuardDevice(t, ctx, store, 42)
	request := testWireGuardRequest("job-legacy", WireGuardSerial, device)
	if _, err := store.EnqueueWireGuardJob(ctx, request, registrationTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `
		DROP TRIGGER record_released_wireguard_peers;
		DROP TABLE released_wireguard_peers;
		DROP TRIGGER discovery_device_deleted;
		DROP TRIGGER discovery_device_changed;
		DROP TABLE discovery_peer_replacements;
		DROP TABLE discovery_requests;
		DROP TABLE enrollment_invites;
		DROP TABLE firmware_operation;
		DROP TABLE admin_audit;
		PRAGMA user_version = 4;
	`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTestRegistry(t, ctx, path)
	job, err := store.GetWireGuardJob(ctx, request.ID)
	if err != nil || len(job.Targets) != 1 || job.Targets[0].State != WireGuardPending {
		t.Fatalf("queue changed during audit migration: %+v, %v", job, err)
	}
	if list, err := store.ListAdminAudit(ctx, 10, 0, registrationTime); err != nil || list.Total != 0 {
		t.Fatalf("audit after migration: %+v, %v", list, err)
	}
}

func TestAuditRetentionAndAtomicBulkFailure(t *testing.T) {
	ctx := testContext(t)
	store := openTestRegistry(t, ctx, filepath.Join(t.TempDir(), "registry.sqlite"))
	device := testWireGuardDevice(t, ctx, store, 42)
	now := registrationTime
	if _, err := store.BulkManageDevices(ctx, "block", []string{device.MAC, testMAC(99)}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown bulk target: %v", err)
	}
	got, err := store.DeviceByMAC(ctx, device.MAC)
	if err != nil || got.Blocked {
		t.Fatalf("partial block was not rolled back: %+v, %v", got, err)
	}
	if list, err := store.ListAdminAudit(ctx, 10, 0, now); err != nil || list.Total != 0 {
		t.Fatalf("failed transaction was audited: %+v, %v", list, err)
	}
	if changed, err := store.BulkManageDevices(ctx, "block", []string{device.MAC}, now); err != nil || changed != 1 {
		t.Fatalf("bulk block: %d, %v", changed, err)
	}
	if changed, err := store.BulkManageDevices(ctx, "block", []string{device.MAC}, now); err != nil || changed != 0 {
		t.Fatalf("duplicate block: %d, %v", changed, err)
	}
	for _, check := range []struct {
		at   time.Time
		want int
	}{{now.Add(adminAuditRetention - time.Millisecond), 1}, {now.Add(adminAuditRetention), 0}} {
		if list, err := store.ListAdminAudit(ctx, 10, 0, check.at); err != nil || list.Total != check.want {
			t.Fatalf("audit at %s: %+v, %v", check.at, list, err)
		}
	}
	if err := store.PruneAdminAudit(ctx, now.Add(adminAuditRetention)); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := store.db.QueryRowContext(ctx, `SELECT count(*) FROM admin_audit`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("old rows were not purged: %d, %v", rows, err)
	}
}
