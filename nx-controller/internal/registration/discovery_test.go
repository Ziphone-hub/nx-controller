package registration

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
)

func TestPublicDiscoveryRequiresProofAndOperatorApproval(t *testing.T) {
	const mac = "02:19:24:11:37:05"
	store, err := registry.Open(t.Context(), filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	legacyToken := changeToken(t, store)
	key := newKey(t)
	pub := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	first := regprotocol.ChallengeRequest{MAC: mac, PublicKey: pub}
	assertStatus(t, discoveryCall(NewEnrollment(store), http.MethodPost, regprotocol.DiscoveryChallengePath, first), http.StatusNotFound)
	h := NewEnrollmentWithDiscovery(store)
	assertStatus(t, call(h.(*handler), http.MethodPost, regprotocol.DiscoveryChallengePath, legacyToken, first), http.StatusBadRequest)

	makeProof := func() regprotocol.CompleteRequest {
		challengeResponse := discoveryCall(h, http.MethodPost, regprotocol.DiscoveryChallengePath, first)
		assertStatus(t, challengeResponse, http.StatusOK)
		var challenge regprotocol.Challenge
		if err := json.Unmarshal(challengeResponse.Body.Bytes(), &challenge); err != nil {
			t.Fatal(err)
		}
		peer, err := regprotocol.ParsePublicKey(challenge.ServerKey)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := regprotocol.Proof(key, peer, challenge, mac, pub)
		if err != nil {
			t.Fatal(err)
		}
		poll := randomSecret(t)
		bound, err := regprotocol.BindPoll(proof, poll)
		if err != nil {
			t.Fatal(err)
		}
		return regprotocol.CompleteRequest{ChallengeID: challenge.ID, Proof: bound, PollSecret: poll}
	}

	bad := makeProof()
	bad.PollSecret = randomSecret(t)
	assertStatus(t, discoveryCall(h, http.MethodPost, regprotocol.DiscoveryPath, bad), http.StatusForbidden)
	request := makeProof()
	pending := discoveryCall(h, http.MethodPost, regprotocol.DiscoveryPath, request)
	assertStatus(t, pending, http.StatusAccepted)
	var wait regprotocol.Result
	if err := json.Unmarshal(pending.Body.Bytes(), &wait); err != nil {
		t.Fatal(err)
	}
	code, _ := regprotocol.DiscoveryVerificationCode(pub)
	if wait.Status != registry.RegistrationPending || wait.Address != "" || wait.DiscoveryCode != code {
		t.Fatalf("unexpected pending result: %+v", wait)
	}
	peers, err := store.EnrollmentPeers(t.Context())
	if err != nil || len(peers) != 0 {
		t.Fatalf("pending device got a peer: %+v, %v", peers, err)
	}
	assertStatus(t, call(h.(*handler), http.MethodGet, regprotocol.DiscoveryStatusPath, legacyToken, nil), http.StatusNotFound)
	assertStatus(t, call(h.(*handler), http.MethodGet, regprotocol.DiscoveryStatusPath, request.PollSecret, nil), http.StatusAccepted)
	if _, err := store.AcceptDiscovery(t.Context(), wait.RequestID, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	approved := call(h.(*handler), http.MethodGet, regprotocol.DiscoveryStatusPath, request.PollSecret, nil)
	assertStatus(t, approved, http.StatusOK)
	var ready regprotocol.Result
	if err := json.Unmarshal(approved.Body.Bytes(), &ready); err != nil {
		t.Fatal(err)
	}
	peers, err = store.EnrollmentPeers(t.Context())
	if err != nil || len(peers) != 1 || peers[0].PublicKey != pub || peers[0].Address != ready.Address ||
		ready.Status != registry.RegistrationRegistered || ready.Address != "10.250.0.2" || ready.DiscoveryCode != "" {
		t.Fatalf("expected one approved peer: %+v, result=%+v, err=%v", peers, ready, err)
	}
}

func discoveryCall(h http.Handler, method, path string, value any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(value)
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	return resp
}
