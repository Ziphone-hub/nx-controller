//go:build linux

package backup_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nx-controller/internal/backup"
	"nx-controller/internal/registry"
)

func TestEnrollmentBackupRejectsHalfPair(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "etc", "nx-controller")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := registry.Open(t.Context(), filepath.Join(state, "nx.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "backup.key")
	if err := backup.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"enrollment.pem", "enrollment.key"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(state, name)
			if err := os.WriteFile(path, []byte("fixture TLS member"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Remove(path) })
			output := filepath.Join(t.TempDir(), "incomplete.nxbackup")
			if _, err := backup.Create(t.Context(), root, output, key); err == nil ||
				!strings.Contains(err.Error(), "complete enrollment TLS pair") {
				t.Fatalf("unexpected incomplete backup result: %v", err)
			}
			if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("incomplete backup was published: %v", err)
			}
		})
	}
}

func TestOnlineBackupAndConfirmedAtomicRestore(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	state := filepath.Join(root, "etc", "nx-controller")
	wireguard := filepath.Join(root, "etc", "nx-wireguard")
	config := filepath.Join(root, "etc", "config")
	for _, directory := range []string{state, wireguard, config} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	selected := map[string][]byte{
		"etc/nx-controller/ca.key":             []byte("fixture CA private key"),
		"etc/nx-controller/ca.pem":             []byte("fixture CA certificate"),
		"etc/nx-controller/registration.token": []byte("fixture registration token"),
		"etc/nx-controller/server-public.key":  []byte("fixture public key"),
		"etc/nx-controller/tls-chain.pem":      []byte("fixture TLS chain"),
		"etc/nx-controller/tls.key":            []byte("fixture private TLS key"),
		"etc/nx-controller/enrollment.pem":     []byte("fixture enrollment certificate"),
		"etc/nx-controller/enrollment.key":     []byte("fixture private enrollment TLS key"),
		"etc/nx-wireguard/plan.json":           []byte("fixture configured plan"),
		"etc/nx-wireguard/server.key":          []byte("fixture private WireGuard key"),
		"etc/config/nx_backup":                 []byte("fixture backup schedule"),
		"etc/config/nx_controller":             []byte("fixture controller services"),
		"etc/config/nx_wireguard":              []byte("fixture UCI settings"),
	}
	for name, content := range selected {
		if err := os.WriteFile(filepath.Join(root, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	excluded := filepath.Join(state, "backup.key")
	if err := backup.CreateKey(excluded); err != nil {
		t.Fatal(err)
	}
	store, err := registry.Open(ctx, filepath.Join(state, "nx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Now().UTC()
	a, err := store.RegisterVerified(ctx, "02:00:00:00:20:01", publicKey(t), at)
	if err != nil {
		t.Fatal(err)
	}
	b, err := store.RegisterVerified(ctx, "02:00:00:00:20:02", publicKey(t), at)
	if err != nil {
		t.Fatal(err)
	}
	job := registry.WireGuardJobRequest{
		ID: "snapshot-issued-commit", Mode: registry.WireGuardSerial,
		Payload: registry.WireGuardJobPayload{Endpoint: "192.0.2.10:51820", ServerPublicKey: publicKey(t)},
		Targets: []registry.WireGuardTargetSpec{
			{MAC: a.MAC, ExpectedVersion: a.ConfigVersion},
			{MAC: b.MAC, ExpectedVersion: b.ConfigVersion},
		},
	}
	if _, err := store.EnqueueWireGuardJob(ctx, job, at); err != nil {
		t.Fatal(err)
	}
	issued, err := store.ClaimWireGuardJob(ctx, a.MAC, a.PublicKey, at)
	if err != nil {
		t.Fatal(err)
	}
	receipt := registry.WireGuardJobReceipt{JobID: job.ID, MAC: a.MAC, PublicKey: a.PublicKey, Attempt: issued.Attempt}
	if target, err := store.PermitWireGuardCommit(ctx, receipt, at); err != nil || target.State != registry.WireGuardCommitOffered {
		t.Fatalf("commit offer: %+v, %v", target, err)
	}
	if wal, err := os.Stat(filepath.Join(state, "nx.db-wal")); err != nil || wal.Size() == 0 {
		t.Fatalf("fixture must use an active WAL: %v", err)
	}
	out := t.TempDir()
	key, secondKey := filepath.Join(out, "recovery.key"), filepath.Join(out, "other.key")
	for _, path := range []string{key, secondKey} {
		if err := backup.CreateKey(path); err != nil {
			t.Fatal(err)
		}
	}
	keyBefore, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.CreateKey(key); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing key must be preserved: %v", err)
	}
	if keyAfter, err := os.ReadFile(key); err != nil || !bytes.Equal(keyBefore, keyAfter) {
		t.Fatalf("existing key changed: %v", err)
	}
	archive := filepath.Join(out, "bpi.nxbackup")
	info, err := backup.Create(ctx, root, archive, key)
	if err != nil {
		t.Fatal(err)
	}
	check, err := backup.Verify(ctx, archive, key)
	if err != nil || check != info || len(info.ID) != 32 || info.RestoredBytes <= 0 {
		t.Fatalf("verify backup: %+v, %v", check, err)
	}
	windowsKey := filepath.Join(out, "windows.key")
	if err := os.WriteFile(windowsKey, bytes.ReplaceAll(keyBefore, []byte("\n"), []byte("\r\n")), 0600); err != nil {
		t.Fatal(err)
	}
	if check, err := backup.Verify(ctx, archive, windowsKey); err != nil || check != info {
		t.Fatalf("verify backup with CRLF key: %+v, %v", check, err)
	}
	if _, err := backup.Verify(ctx, archive, secondKey); err == nil {
		t.Fatal("accepted the wrong recovery key")
	}
	encrypted, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, []byte("fixture registration token")) || bytes.Contains(encrypted, keyBefore) {
		t.Fatal("backup leaked plaintext")
	}
	if bytes.Contains(encrypted, selected["etc/nx-controller/enrollment.key"]) {
		t.Fatal("backup leaked the enrollment TLS key")
	}
	if _, err := backup.Create(ctx, root, archive, key); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing archive must be preserved: %v", err)
	}
	if original, err := os.ReadFile(archive); err != nil || !bytes.Equal(original, encrypted) {
		t.Fatalf("the existing archive changed: %v", err)
	}
	tampered := filepath.Join(out, "corrupt.nxbackup")
	encrypted[len(encrypted)-1] ^= 1
	if err := os.WriteFile(tampered, encrypted, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Verify(ctx, tampered, key); err == nil {
		t.Fatal("accepted a modified ciphertext")
	}

	target := t.TempDir()
	if _, err := backup.Restore(ctx, archive, key, target, "different-id"); err == nil {
		t.Fatal("restored without matching administrative confirmation")
	}
	if found, err := os.ReadDir(target); err != nil || len(found) != 0 {
		t.Fatalf("invalid confirmation touched the recovery target: %v, %v", found, err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := backup.Restore(ctx, archive, key, target, info.ID)
			results <- err
		}()
	}
	completed := 0
	for range 2 {
		if <-results == nil {
			completed++
		}
	}
	if completed != 1 {
		t.Fatalf("expected exactly one concurrent restore, got %d", completed)
	}
	for name, original := range selected {
		path := filepath.Join(target, name)
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, original) {
			t.Fatalf("restored %s differs: %v", name, err)
		}
		if mode, err := os.Stat(path); err != nil || mode.Mode().Perm() != 0600 {
			t.Fatalf("restored %s has unsafe permissions: %v", name, err)
		}
	}
	for _, name := range []string{"nx.db-wal", "nx.db-shm", "backup.key"} {
		if _, err := os.Lstat(filepath.Join(target, "etc", "nx-controller", name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected restored %s: %v", name, err)
		}
	}
	restored, err := registry.Open(ctx, filepath.Join(target, "etc", "nx-controller", "nx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	recovered, err := restored.GetWireGuardJob(ctx, job.ID)
	if err != nil || len(recovered.Targets) != 2 || recovered.Targets[0].State != registry.WireGuardCommitOffered ||
		recovered.Targets[1].State != registry.WireGuardPending || recovered.Targets[0].RollbackAt == nil ||
		!recovered.Targets[0].RollbackAt.Equal(*issued.RollbackAt) {
		t.Fatalf("backup lost a WAL record, deadline, or pending target: %+v, %v", recovered, err)
	}
	for range 2 {
		target, err := restored.ConfirmWireGuardJob(ctx, receipt, at)
		if err != nil || target.State != registry.WireGuardConfirmed {
			t.Fatalf("retry of original receipt: %+v, %v", target, err)
		}
	}
	device, err := restored.DeviceByMAC(ctx, a.MAC)
	if err != nil || device.ConfigVersion != a.ConfigVersion+1 {
		t.Fatalf("restored confirmation changed version more or less than once: %+v, %v", device, err)
	}
	device, err = store.DeviceByMAC(ctx, a.MAC)
	if err != nil || device.ConfigVersion != a.ConfigVersion {
		t.Fatalf("changing recovery target altered live SQLite: %+v, %v", device, err)
	}
	symlinkTarget := t.TempDir()
	anchor := t.TempDir()
	if err := os.Symlink(anchor, filepath.Join(symlinkTarget, "etc")); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Restore(ctx, archive, key, symlinkTarget, info.ID); err == nil {
		t.Fatal("restored through a symlink")
	}
	if found, err := os.ReadDir(anchor); err != nil || len(found) != 0 {
		t.Fatalf("symlink restore touched another directory: %v, %v", found, err)
	}
}

func publicKey(t *testing.T) string {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
}
