//go:build linux

package backup

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"nx-controller/internal/registry"
)

func TestPhoneBackupAndRestore(t *testing.T) {
	bin, err := exec.LookPath("uci")
	if err != nil {
		t.Skip("native OpenWrt UCI is required")
	}
	stage := t.TempDir()
	config := filepath.Join(stage, "config")
	if err := os.Mkdir(config, 0700); err != nil {
		t.Fatal(err)
	}
	// Scope all simulated live UCI operations to an isolated test directory.
	if err := os.WriteFile(filepath.Join(stage, "uci"), []byte("#!/bin/sh\nexec \"$TEST_UCI\" -c \"$TEST_CONFIG\" -t \"$TEST_DELTA\" \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_UCI", bin)
	t.Setenv("TEST_CONFIG", config)
	t.Setenv("TEST_DELTA", t.TempDir())
	t.Setenv("PATH", stage+":"+os.Getenv("PATH"))
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := phoneState{51821, base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())}
	member := filepath.Join(stage, "phone.json")
	data, _ := json.Marshal(s)
	if err := os.WriteFile(member, data, 0600); err != nil {
		t.Fatal(err)
	}
	network := filepath.Join(config, "network")
	wan := "config interface 'wan'\n\toption proto 'dhcp'\n\toption placeholder 'EXCLUDED_SENTINEL'\n"
	if err := os.WriteFile(network, []byte(wan), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RestorePhone(t.Context(), member, false); err != nil {
		t.Fatal(err)
	}
	unchanged, _ := os.ReadFile(network)
	if string(unchanged) != wan {
		t.Fatal("check modified network")
	}
	for i := 0; i < 2; i++ {
		if err := RestorePhone(t.Context(), member, true); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := os.ReadFile(network)
	if err != nil || !bytes.Contains(stored, []byte("EXCLUDED_SENTINEL")) {
		t.Fatal("lost unrelated network settings")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc", "config"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "config", "network"), stored, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(filepath.Join(root, databasePath)), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := registry.Open(t.Context(), filepath.Join(root, databasePath))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	archive, backupKey := filepath.Join(stage, "snapshot.nxbackup"), filepath.Join(stage, "backup.key")
	if err := CreateKey(backupKey); err != nil {
		t.Fatal(err)
	}
	info, err := Create(t.Context(), root, archive, backupKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := Verify(t.Context(), archive, backupKey)
	if err != nil || verified.ID != info.ID {
		t.Fatalf("verify snapshot: %v", err)
	}
	restored := t.TempDir()
	if _, err := Restore(t.Context(), archive, backupKey, restored, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(restored, "etc", "config", "network")); !os.IsNotExist(err) {
		t.Fatal("archived unrelated network configuration")
	}
	actual, err := os.ReadFile(filepath.Join(restored, phonePath))
	if err != nil || !bytes.Equal(actual, data) {
		t.Fatalf("phone snapshot round trip: %v", err)
	}
	other := s
	other.Port++
	data, _ = json.Marshal(other)
	if err := os.WriteFile(member, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := RestorePhone(t.Context(), member, true); err == nil {
		t.Fatal("replaced conflicting phone network")
	}
	after, _ := os.ReadFile(network)
	if !bytes.Equal(after, stored) {
		t.Fatal("rejected recovery changed network")
	}
}

func TestPhoneMemberValidation(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := phoneState{51821, base64.StdEncoding.EncodeToString(key.Bytes()), ""}
	data, _ := json.Marshal(s)
	if _, err := decodePhone(data); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		strings.Replace(string(data), "51821", "0", 1),
		strings.Replace(string(data), s.PrivateKey, s.PrivateKey+"'", 1),
		strings.Replace(string(data), "{", "{\"port\":51821,", 1),
		strings.Replace(string(data), "{", "{\"wan\":\"dhcp\",", 1),
	} {
		if _, err := decodePhone([]byte(invalid)); err == nil {
			t.Fatal("invalid phone backup accepted")
		}
	}
	batch, err := phoneBatch(phoneState{}, s)
	if err != nil || strings.Contains(batch, "nx_admin_phone") {
		t.Fatal("created peer on unpaired phone interface")
	}
	if _, err := phoneBatch(s, s); err != nil {
		t.Fatal(err)
	}
}
