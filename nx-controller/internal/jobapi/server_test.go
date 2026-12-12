package jobapi

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"nx-controller/internal/jobapi/protocol"
	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
)

func TestPrivateWireGuardJobProofAndDurableReceipt(t *testing.T) {
	ctx := t.Context()
	store, err := registry.Open(ctx, filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	now := time.Now().UTC()
	device, err := store.RegisterVerified(ctx, "02:00:00:00:00:07", key, now)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := store.EnqueueWireGuardJob(ctx, registry.WireGuardJobRequest{
		ID: "job-test", Mode: registry.WireGuardSerial,
		Payload: registry.WireGuardJobPayload{
			Endpoint: "192.0.2.111:51820", ServerPublicKey: base64.StdEncoding.EncodeToString(peerKey.PublicKey().Bytes()),
		},
		Targets: []registry.WireGuardTargetSpec{{MAC: device.MAC, ExpectedVersion: device.ConfigVersion}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	handler := New(store, nil).(*server)
	handler.now = func() time.Time { return now }
	call := func(scheme, address, path string, value any, want int, result any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, scheme+"://controller.test"+path, bytes.NewReader(data))
		request.RemoteAddr = net.JoinHostPort(address, "51515")
		request.Header.Set("X-Forwarded-For", device.Address)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s: got %d %q, want %d", path, response.Code, response.Body, want)
		}
		if result != nil {
			if err := json.Unmarshal(response.Body.Bytes(), result); err != nil {
				t.Fatal(err)
			}
		}
	}
	issue := func(request protocol.ChallengeRequest) protocol.Challenge {
		t.Helper()
		now = now.Add(time.Second)
		var reply protocol.Challenge
		call("https", device.Address, protocol.ChallengePath, request, 201, &reply)
		return reply
	}
	signed := func(request protocol.ChallengeRequest, reply protocol.Challenge) protocol.ActionRequest {
		t.Helper()
		serverKey, err := regprotocol.ParsePublicKey(reply.ServerKey)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := protocol.Proof(private, serverKey, request, reply)
		if err != nil {
			t.Fatal(err)
		}
		return protocol.ActionRequest{ChallengeID: reply.ID, Proof: protocol.EncodeProof(proof)}
	}
	claim := protocol.ChallengeRequest{MAC: device.MAC, PublicKey: key, Operation: protocol.Claim}
	call("http", device.Address, protocol.ChallengePath, claim, 403, nil)
	call("https", "10.250.0.3", protocol.ChallengePath, claim, 403, nil)
	call("https", "192.168.11.5", protocol.ChallengePath, claim, 403, nil)
	expired := signed(claim, issue(claim))
	call("https", device.Address, protocol.ChallengePath, claim, 429, nil)
	now = now.Add(challengeTTL)
	call("https", device.Address, protocol.ActionPath, expired, 403, nil)
	issued := signed(claim, issue(claim))
	call("https", "10.250.0.3", protocol.ActionPath, issued, 403, nil)
	var delivery struct {
		registry.WireGuardDelivery
		RemainingMS int64 `json:"remaining_ms"`
	}
	call("https", device.Address, protocol.ActionPath, issued, 200, &delivery)
	call("https", device.Address, protocol.ActionPath, issued, 403, nil)
	if delivery.State != registry.WireGuardIssued || delivery.JobID != queued.ID ||
		delivery.CandidateVersion != device.ConfigVersion+1 || delivery.RollbackAt == nil ||
		delivery.RemainingMS < 179999 || delivery.RemainingMS > 180000 {
		t.Fatalf("unexpected delivery: %+v", delivery)
	}
	permit := protocol.ChallengeRequest{
		MAC: device.MAC, PublicKey: key, Operation: protocol.Permit, JobID: delivery.JobID, Attempt: delivery.Attempt,
	}
	confirmed := permit
	confirmed.Operation = protocol.Confirmed
	mismatch := issue(permit)
	call("https", device.Address, protocol.ActionPath, signed(confirmed, mismatch), 403, nil)
	call("https", device.Address, protocol.ActionPath, signed(permit, mismatch), 403, nil)
	var target registry.WireGuardJobTarget
	call("https", device.Address, protocol.ActionPath, signed(permit, issue(permit)), 200, &target)
	if target.State != registry.WireGuardCommitOffered {
		t.Fatalf("commit permit returned %+v", target)
	}
	before, err := store.DeviceByMAC(ctx, device.MAC)
	if err != nil || before.ConfigVersion != device.ConfigVersion {
		t.Fatalf("permit changed committed config version: %+v, %v", before, err)
	}
	now = delivery.RollbackAt.Add(time.Second)
	if err := store.SetDeviceBlocked(ctx, device.MAC, true); err != nil {
		t.Fatal(err)
	}
	call("https", device.Address, protocol.ChallengePath, claim, 403, nil)
	call("https", device.Address, protocol.ActionPath, signed(confirmed, issue(confirmed)), 200, &target)
	if target.State != registry.WireGuardConfirmed {
		t.Fatalf("durable final receipt: %+v", target)
	}
	after, err := store.DeviceByMAC(ctx, device.MAC)
	if err != nil || after.ConfigVersion != delivery.CandidateVersion {
		t.Fatalf("durable receipt did not advance version: %+v, %v", after, err)
	}
}
