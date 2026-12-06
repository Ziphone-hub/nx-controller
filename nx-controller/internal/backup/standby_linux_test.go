package backup_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nx-controller/internal/backup"
	"nx-controller/internal/registry"
)

func TestStandbyImportAuthenticatesSourceAndIncreasesGeneration(t *testing.T) {
	ctx := t.Context()
	root, output, receiver := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.Chmod(receiver, 0700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(root, "etc", "nx-controller")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "standby-only"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := registry.Open(ctx, filepath.Join(state, "nx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.RegisterVerified(ctx, "02:00:00:00:40:01", publicKey(t), time.Now()); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(output, "backup.key")
	if err := backup.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	source, otherSource := strings.Repeat("a", 32), strings.Repeat("b", 32)
	export := func(generation uint64, from string) (string, backup.Info) {
		t.Helper()
		file := filepath.Join(output, fmt.Sprintf("%s-%d.nxbackup", from, generation))
		info, err := backup.ExportStandby(ctx, root, file, key, backup.StandbyVersion{Source: from, Generation: generation})
		if err != nil {
			t.Fatal(err)
		}
		return file, info
	}
	second, info := export(2, source)
	first, late := export(1, source)
	other, outside := export(3, otherSource)
	verify, err := backup.Verify(ctx, second, key)
	if err != nil || verify.ID != info.ID || verify.Standby == nil || *verify.Standby != *info.Standby {
		t.Fatalf("standby metadata: %+v, %v", verify, err)
	}
	install := func(path, from, id string) error {
		_, err := backup.ImportStandby(ctx, path, key, receiver, from, id)
		return err
	}
	if err := install(second, source, late.ID); err == nil {
		t.Fatal("accepted the wrong confirmation")
	}
	if err := install(other, source, outside.ID); err == nil {
		t.Fatal("accepted a different authenticated source")
	}
	if err := install(second, source, info.ID); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []struct{ file, source, id string }{
		{first, source, late.ID}, {second, source, info.ID}, {other, otherSource, outside.ID},
	} {
		if err := install(invalid.file, invalid.source, invalid.id); err == nil {
			t.Fatal("accepted a stale generation or changed the source for an existing standby store")
		}
	}
	third, next := export(3, source)
	if err := install(third, source, next.ID); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(receiver, "generation-00000000000000000003", "etc", "nx-controller")
	restored, err := registry.Open(ctx, filepath.Join(staged, "nx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if count, err := restored.Count(ctx); err != nil || count != 1 {
		t.Fatalf("standby registry count = %d, %v", count, err)
	}
	if _, err := os.Lstat(filepath.Join(staged, "standby-only")); !os.IsNotExist(err) {
		t.Fatalf("standby role was copied in the archive: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(receiver, "etc")); !os.IsNotExist(err) {
		t.Fatalf("standby import wrote outside the staged generation: %v", err)
	}
}
