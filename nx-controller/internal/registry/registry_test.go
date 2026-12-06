package registry

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var registrationTime = time.Date(2026, 12, 4, 17, 14, 15, 0, time.UTC)

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func openTestRegistry(t *testing.T, ctx context.Context, path string) *Store {
	t.Helper()
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func testKey(label string) string {
	sum := sha256.Sum256([]byte(label))
	key, err := ecdh.X25519().NewPrivateKey(sum[:])
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func testMAC(n int) string {
	return fmt.Sprintf("02:00:00:00:%02x:%02x", n>>8, n&255)
}

func requireCount(t *testing.T, ctx context.Context, store *Store, want int) {
	t.Helper()
	got, err := store.Count(ctx)
	if err != nil || got != want {
		t.Fatalf("device count = %d, error = %v; want %d", got, err, want)
	}
}

func TestRegistrationLifecycle(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "registry.sqlite")
	store := openTestRegistry(t, ctx, path)
	mac, key := testMAC(10), testKey("original")
	device, err := store.RegisterVerified(ctx, strings.ToUpper(mac), key, registrationTime)
	if err != nil {
		t.Fatal(err)
	}
	if device.MAC != mac || device.PublicKey != key || device.Address != "10.250.0.2" ||
		device.Name != mac+"_04.12.2026_20-14-15" || !device.RegisteredAt.Equal(registrationTime) {
		t.Fatalf("unexpected first registration: %+v", device)
	}

	retry, err := store.RegisterVerified(ctx, mac, key, registrationTime.Add(time.Minute))
	if err != nil || retry != device {
		t.Fatalf("idempotent registration: got %+v, error %v; want %+v", retry, err, device)
	}
	if _, err := store.RegisterVerified(ctx, mac, testKey("new"), registrationTime); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("changed key: got %v; want ErrApprovalRequired", err)
	}
	if _, err := store.RegisterVerified(ctx, testMAC(11), key, registrationTime); !errors.Is(err, ErrKeyInUse) {
		t.Fatalf("key collision: got %v; want ErrKeyInUse", err)
	}
	requireCount(t, ctx, store, 1)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store = openTestRegistry(t, ctx, path)
	persisted, err := store.DeviceByMAC(ctx, mac)
	if err != nil || persisted != device {
		t.Fatalf("after reopening: got %+v, error %v; want %+v", persisted, err, device)
	}
	if err := store.Delete(ctx, mac); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DeviceByMAC(ctx, mac); !errors.Is(err, ErrNotFound) {
		t.Fatalf("lookup after delete: got %v; want ErrNotFound", err)
	}
	if err := store.Delete(ctx, mac); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete absent device: got %v; want ErrNotFound", err)
	}
	replacement, err := store.RegisterVerified(ctx, mac, testKey("new"), registrationTime.Add(time.Minute))
	if err != nil || replacement.Address != device.Address || replacement.Name == device.Name {
		t.Fatalf("re-enrolling removed MAC: got %+v, error %v; want reused IP and new name", replacement, err)
	}
	if err := store.Check(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidRegistration(t *testing.T) {
	ctx := testContext(t)
	store := openTestRegistry(t, ctx, filepath.Join(t.TempDir(), "registry.sqlite"))
	key := testKey("valid")
	tests := []struct {
		name string
		mac  string
		key  string
		want error
	}{
		{"wrong MAC length", "02:00:00:00:00", key, ErrInvalidMAC},
		{"multicast MAC", "03:00:00:00:00:01", key, ErrInvalidMAC},
		{"zero MAC", "00:00:00:00:00:00", key, ErrInvalidMAC},
		{"malformed key", testMAC(1), "not-a-key", ErrInvalidPublicKey},
		{"truncated key", testMAC(1), key[:len(key)-1], ErrInvalidPublicKey},
		{"key with newline", testMAC(1), key + "\n", ErrInvalidPublicKey},
		{"zero key", testMAC(1), base64.StdEncoding.EncodeToString(make([]byte, 32)), ErrInvalidPublicKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := store.RegisterVerified(ctx, tt.mac, tt.key, registrationTime)
			if !errors.Is(err, tt.want) {
				t.Fatalf("invalid registration: got %v; want %v", err, tt.want)
			}
		})
	}
	requireCount(t, ctx, store, 0)
	device, err := store.RegisterVerified(ctx, testMAC(1), key, registrationTime)
	if err != nil || device.Address != "10.250.0.2" {
		t.Fatalf("first valid registration: address %q, error %v", device.Address, err)
	}
}

func TestRegistrationRollsBackOnInsertError(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "registry.sqlite")
	store := openTestRegistry(t, ctx, path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `
		CREATE TRIGGER reject_test_device BEFORE INSERT ON devices
		BEGIN
			SELECT RAISE(ABORT, 'injected insert failure');
		END`); err != nil {
		t.Fatal(err)
	}

	mac, key := testMAC(1), testKey("retry after transaction error")
	if _, err := store.RegisterVerified(ctx, mac, key, registrationTime); err == nil {
		t.Fatal("registration succeeded after injected SQLite error")
	}
	requireCount(t, ctx, store, 0)
	if _, err := db.ExecContext(ctx, "DROP TRIGGER reject_test_device"); err != nil {
		t.Fatal(err)
	}
	device, err := store.RegisterVerified(ctx, mac, key, registrationTime)
	if err != nil || device.Address != "10.250.0.2" {
		t.Fatalf("registration after rollback: address %q, error %v", device.Address, err)
	}
	requireCount(t, ctx, store, 1)
}

func TestConcurrentAllocationAndCapacity(t *testing.T) {
	const clients = 500
	const workers = 20
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "registry.sqlite")
	stores := []*Store{openTestRegistry(t, ctx, path), openTestRegistry(t, ctx, path)}
	devices := make([]Device, clients)
	errs := make([]error, clients)
	jobs := make(chan int, clients)
	var workersDone sync.WaitGroup
	for i := 0; i < workers; i++ {
		workersDone.Add(1)
		go func(store *Store) {
			defer workersDone.Done()
			for index := range jobs {
				devices[index], errs[index] = store.RegisterVerified(ctx, testMAC(index+1), testKey(fmt.Sprint(index)), registrationTime)
			}
		}(stores[i%len(stores)])
	}
	for index := range clients {
		jobs <- index
	}
	close(jobs)
	workersDone.Wait()

	seen := make(map[netip.Addr]bool, clients)
	pool := netip.MustParsePrefix("10.250.0.0/20")
	for index, device := range devices {
		if errs[index] != nil {
			t.Fatalf("client %d: %v", index+1, errs[index])
		}
		addr, err := netip.ParseAddr(device.Address)
		if err != nil || !pool.Contains(addr) || seen[addr] {
			t.Fatalf("client %d has invalid or duplicate address %q", index+1, device.Address)
		}
		seen[addr] = true
	}
	for addr := netip.MustParseAddr("10.250.0.2"); len(seen) > 0; addr = addr.Next() {
		if !seen[addr] {
			t.Fatalf("first-free allocation skipped %s", addr)
		}
		delete(seen, addr)
	}
	requireCount(t, ctx, stores[0], clients)
	if _, err := stores[0].RegisterVerified(ctx, testMAC(clients+1), testKey("extra"), registrationTime); !errors.Is(err, ErrCapacity) {
		t.Fatalf("registration past capacity: got %v; want ErrCapacity", err)
	}
	retry, err := stores[1].RegisterVerified(ctx, testMAC(1), testKey("0"), registrationTime.Add(time.Minute))
	if err != nil || retry != devices[0] {
		t.Fatalf("retry at capacity: got %+v, error %v; want %+v", retry, err, devices[0])
	}
	if err := stores[0].Delete(ctx, testMAC(1)); err != nil {
		t.Fatal(err)
	}
	newDevice, err := stores[1].RegisterVerified(ctx, testMAC(clients+1), testKey("extra"), registrationTime)
	if err != nil || newDevice.Address != devices[0].Address {
		t.Fatalf("replacement at capacity: address %q, error %v; want %s", newDevice.Address, err, devices[0].Address)
	}
	requireCount(t, ctx, stores[0], clients)
	if err := stores[1].Check(ctx); err != nil {
		t.Fatal(err)
	}
}
