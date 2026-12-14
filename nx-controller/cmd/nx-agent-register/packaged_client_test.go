package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	enrollment "nx-controller/internal/registration"
	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
)

// Set NX_TEST_PACKAGED_AGENT to the nx-agent-register extracted from the package.
// On non-ARM hosts set NX_TEST_AARCH64_RUNNER to the qemu-aarch64 executable.
func TestPackagedClientDiscovery(t *testing.T) {
	binary := os.Getenv("NX_TEST_PACKAGED_AGENT")
	if binary == "" {
		t.Skip("requires a packaged nx-agent-register")
	}
	dir := t.TempDir()
	ctx := t.Context()
	store, err := registry.Open(ctx, filepath.Join(dir, "controller.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server := httptest.NewTLSServer(enrollment.NewEnrollmentWithDiscovery(store))
	defer server.Close()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "device.key")
	writeFixture(t, keyFile, base64.StdEncoding.EncodeToString(key.Bytes())+"\n")
	caFile := trustFixture(t, server, dir)
	call := func(action string, args ...string) regprotocol.Result {
		t.Helper()
		flags := []string{action, "-url", server.URL, "-key-file", keyFile,
			"-poll-file", filepath.Join(dir, "poll"), "-ca-file", caFile}
		cmd := exec.CommandContext(ctx, binary, append(flags, args...)...)
		if runner := os.Getenv("NX_TEST_AARCH64_RUNNER"); runner != "" {
			cmd = exec.CommandContext(ctx, runner, cmd.Args...)
		}
		data, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s failed: %v", action, err)
		}
		var reply regprotocol.Result
		if err := json.Unmarshal(data, &reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	const mac = "02:22:23:24:25:99"
	reply := call("discover", "-mac", mac)
	if reply.Status != "pending" || reply.Address != "" || reply.RequestID == "" {
		t.Fatal("client did not receive a pending request")
	}
	peers, err := store.EnrollmentPeers(ctx)
	if err != nil || len(peers) != 0 {
		t.Fatal("pending request created a WireGuard peer")
	}
	approved, err := store.AcceptDiscovery(ctx, reply.RequestID, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := call("discovery-status")
	if registered.Status != "registered" || registered.Address != approved.Address || registered.Address == "" {
		t.Fatal("client did not receive the approved tunnel address")
	}
	peers, err = store.EnrollmentPeers(ctx)
	if err != nil || len(peers) != 1 || peers[0].PublicKey != base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()) {
		t.Fatal("controller did not enroll the device's own WireGuard key")
	}
}
