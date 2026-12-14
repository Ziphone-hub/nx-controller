//go:build linux

package backup_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nx-controller/internal/backup"
	"nx-controller/internal/registry"
)

func TestInstallerGrantSurvivesRestoreAndStaysRevoked(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "etc/nx-controller")
	dir := filepath.Join(state, "installation")
	marker := filepath.Join(state, "installation-initialized")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := registry.Open(t.Context(), filepath.Join(state, "nx.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	key := filepath.Join(t.TempDir(), "backup.key")
	if err := backup.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(name string) {
		t.Helper()
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	restore := func() string {
		t.Helper()
		output := filepath.Join(t.TempDir(), "recovery.nxbackup")
		info, err := backup.Create(t.Context(), root, output, key)
		if err != nil {
			t.Fatal(err)
		}
		target := t.TempDir()
		if _, err := backup.Restore(t.Context(), output, key, target, info.ID); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(target, "etc/nx-controller")
	}
	requireFile := func(path, value string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, []byte(value)) {
			t.Fatalf("wrong restored file %s: %v", filepath.Base(path), err)
		}
	}
	requireAbsent := func(path string) {
		t.Helper()
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected restored file %s: %v", filepath.Base(path), err)
		}
	}

	tokenHash := strings.Repeat("a", 64) + "\n"
	write(filepath.Join(dir, "client.sh"), "fixture client")
	write(filepath.Join(dir, "ca.pem"), "fixture CA")
	write(filepath.Join(dir, "token.sha256"), tokenHash)
	write(filepath.Join(dir, "router-command.txt"), "a file only for the operator")
	restored := restore()
	requireFile(filepath.Join(restored, "installation/token.sha256"), tokenHash)
	requireFile(filepath.Join(restored, "installation/ca.pem"), "fixture CA")
	requireFile(filepath.Join(restored, "installation/client.sh"), "fixture client")
	requireFile(filepath.Join(restored, "installation-initialized"), "done\n")
	requireAbsent(filepath.Join(restored, "installation/router-command.txt"))

	remove(filepath.Join(dir, "token.sha256"))
	restored = restore()
	requireAbsent(filepath.Join(restored, "installation/token.sha256"))
	requireFile(filepath.Join(restored, "installation-initialized"), "done\n")

	remove(filepath.Join(dir, "client.sh"))
	remove(filepath.Join(dir, "ca.pem"))
	remove(filepath.Join(dir, "router-command.txt"))
	restored = restore()
	requireFile(filepath.Join(restored, "installation-initialized"), "done\n")
	requireAbsent(filepath.Join(restored, "installation"))

	remove(dir)
	write(marker, "done\n")
	restored = restore()
	requireFile(filepath.Join(restored, "installation-initialized"), "done\n")
	requireAbsent(filepath.Join(restored, "installation"))

	// A backup from an installation predating this feature has no marker.
	remove(marker)
	restored = restore()
	requireAbsent(filepath.Join(restored, "installation-initialized"))
}
