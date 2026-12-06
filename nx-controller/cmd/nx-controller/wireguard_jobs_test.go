package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nx-controller/internal/registry"
)

func TestWireGuardJobCommandStagesAndCancels(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "jobs.db")
	store, err := registry.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	device, err := store.RegisterVerified(ctx, "02:00:00:00:00:01", key, time.Now())
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverKey := base64.StdEncoding.EncodeToString(serverPrivate.PublicKey().Bytes())

	const id = "lab-wave"
	request := registry.WireGuardJobRequest{
		ID: id, Mode: registry.WireGuardSerial,
		Payload: registry.WireGuardJobPayload{Endpoint: "192.0.2.10:51820", ServerPublicKey: serverKey},
		Targets: []registry.WireGuardTargetSpec{{MAC: device.MAC, ExpectedVersion: device.ConfigVersion}},
	}
	jobJSON, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"wireguard-job", "-database", path}
	if err := run(ctx, append(args, "-enqueue"), strings.NewReader(string(jobJSON)+"{}"), &bytes.Buffer{}); err == nil {
		t.Fatal("accepted a second JSON object")
	}
	call := func(input string, options ...string) registry.WireGuardJob {
		t.Helper()
		var output bytes.Buffer
		if err := run(ctx, append(args, options...), strings.NewReader(input), &output); err != nil {
			t.Fatal(err)
		}
		var job registry.WireGuardJob
		if err := json.NewDecoder(&output).Decode(&job); err != nil {
			t.Fatal(err)
		}
		return job
	}
	created := call(string(jobJSON), "-enqueue")
	loaded := call("", "-get", id)
	if created.ID != id || len(created.Targets) != 1 || created.Targets[0].State != registry.WireGuardPending ||
		len(loaded.Targets) != 1 || loaded.Targets[0] != created.Targets[0] || !loaded.CreatedAt.Equal(created.CreatedAt) {
		t.Fatalf("queued job = %+v, read back %+v", created, loaded)
	}
	cancelled := call("", "-cancel", id)
	if len(cancelled.Targets) != 1 || cancelled.Targets[0].State != registry.WireGuardCancelled {
		t.Fatalf("cancelled job = %+v", cancelled)
	}
}
