package registration

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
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

func TestRegistrationAndRotation(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	store, err := registry.Open(t.Context(), filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Now()
	h := newHandler(store, func() time.Time { return now })
	token := changeToken(t, store)
	original, replacement := newKey(t), newKey(t)

	first := begin(t, h, "incorrect", mac, original, http.StatusUnauthorized)
	if first.ID != "" {
		t.Fatal("unauthorized challenge")
	}
	alias := original.PublicKey().Bytes()
	alias[31] |= 0x80
	for _, invalid := range [][]byte{alias, make([]byte, 32)} {
		malformed := regprotocol.ChallengeRequest{MAC: mac, PublicKey: base64.StdEncoding.EncodeToString(invalid)}
		assertStatus(t, call(h, http.MethodPost, regprotocol.ChallengePath, token, malformed), http.StatusBadRequest)
	}
	request := prepare(t, h, token, mac, original)
	validProof := request.Proof
	request.Proof = randomSecret(t)
	assertStatus(t, call(h, http.MethodPost, regprotocol.RegisterPath, token, request), http.StatusForbidden)
	request.Proof = validProof
	assertStatus(t, call(h, http.MethodPost, regprotocol.RegisterPath, token, request), http.StatusConflict)

	request = prepare(t, h, token, mac, original)
	now = now.Add(challengeTTL)
	assertStatus(t, call(h, http.MethodPost, regprotocol.RegisterPath, token, request), http.StatusConflict)

	request = prepare(t, h, token, mac, original)
	rebound := request
	rebound.PollSecret = randomSecret(t)
	assertStatus(t, call(h, http.MethodPost, regprotocol.RegisterPath, token, rebound), http.StatusForbidden)

	request = prepare(t, h, token, mac, original)
	result := complete(t, h, token, request, http.StatusOK)
	if result.Address != "10.250.0.2" || result.Status != "registered" {
		t.Fatalf("new device = %+v", result)
	}
	assertStatus(t, call(h, http.MethodPost, regprotocol.RegisterPath, token, request), http.StatusConflict)
	pollOriginal := request.PollSecret

	request = prepare(t, h, token, mac, replacement)
	pending := complete(t, h, token, request, http.StatusAccepted)
	if pending.RequestID == "" || pending.Address != "" || pending.ExpiresAt == nil || pending.ExpiresAt.Sub(now) != 7*24*time.Hour {
		t.Fatalf("pending = %+v", pending)
	}
	assertStatus(t, call(h, http.MethodGet, regprotocol.StatusPath, request.PollSecret, nil), http.StatusAccepted)
	assertStatus(t, call(h, http.MethodGet, regprotocol.StatusPath, token, nil), http.StatusNotFound)
	oldChallenge := prepare(t, h, token, mac, original)
	newToken := changeToken(t, store)
	assertStatus(t, call(h, http.MethodPost, regprotocol.RegisterPath, token, oldChallenge), http.StatusUnauthorized)
	assertStatus(t, call(h, http.MethodPost, regprotocol.RegisterPath, newToken, oldChallenge), http.StatusConflict)

	approved, err := store.ApproveRegistration(t.Context(), pending.RequestID, now.Add(time.Second))
	if err != nil || approved.Address != result.Address {
		t.Fatalf("approve = %+v, %v", approved, err)
	}
	assertStatus(t, call(h, http.MethodGet, regprotocol.StatusPath, request.PollSecret, nil), http.StatusOK)
	assertStatus(t, call(h, http.MethodGet, regprotocol.StatusPath, pollOriginal, nil), http.StatusNotFound)
	repeated := prepare(t, h, newToken, mac, replacement)
	result = complete(t, h, newToken, repeated, http.StatusOK)
	if result.Address != approved.Address {
		t.Fatalf("idempotent registration = %+v", result)
	}
}

func TestPublicRoutesAndRateLimit(t *testing.T) {
	now := time.Now()
	h := newHandler(nil, func() time.Time { return now })
	request := httptest.NewRequest(http.MethodGet, regprotocol.StatusPath, nil)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	assertStatus(t, response, http.StatusBadRequest)
	assertStatus(t, call(h, http.MethodPost, "/api/v1/admin/registrations", "", nil), http.StatusNotFound)

	limit := new(limiter)
	for range sourceBurst {
		if !limit.allow("192.0.2.1:2345", now) {
			t.Fatal("rate limit applied before the source allowance was spent")
		}
	}
	if limit.allow("[::ffff:192.0.2.1]:4321", now) {
		t.Fatal("changed source port or IPv4 mapping reset rate limit")
	}
	if !limit.allow("192.0.2.1:3456", now.Add(time.Second)) {
		t.Fatal("source allowance did not refill")
	}
}

func changeToken(t *testing.T, store *registry.Store) string {
	t.Helper()
	value := randomSecret(t)
	raw, err := regprotocol.DecodeSecret(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetRegistrationToken(t.Context(), sha256.Sum256(raw[:])); err != nil {
		t.Fatal(err)
	}
	return value
}

func newKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func randomSecret(t *testing.T) string {
	t.Helper()
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func begin(t *testing.T, h *handler, token, mac string, key *ecdh.PrivateKey, code int) regprotocol.Challenge {
	t.Helper()
	request := regprotocol.ChallengeRequest{MAC: mac, PublicKey: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())}
	recorder := call(h, http.MethodPost, regprotocol.ChallengePath, token, request)
	assertStatus(t, recorder, code)
	var value regprotocol.Challenge
	if code == http.StatusOK {
		if err := json.Unmarshal(recorder.Body.Bytes(), &value); err != nil {
			t.Fatal(err)
		}
	}
	return value
}

func prepare(t *testing.T, h *handler, token, mac string, key *ecdh.PrivateKey) regprotocol.CompleteRequest {
	t.Helper()
	challenge := begin(t, h, token, mac, key, http.StatusOK)
	peer, err := regprotocol.ParsePublicKey(challenge.ServerKey)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := regprotocol.Proof(key, peer, challenge, mac, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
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

func complete(t *testing.T, h *handler, token string, req regprotocol.CompleteRequest, code int) regprotocol.Result {
	t.Helper()
	resp := call(h, http.MethodPost, regprotocol.RegisterPath, token, req)
	assertStatus(t, resp, code)
	var result regprotocol.Result
	if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func call(h *handler, method, path, credential string, value any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(value)
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+credential)
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	return resp
}

func assertStatus(t *testing.T, response *httptest.ResponseRecorder, code int) {
	t.Helper()
	if response.Code != code {
		t.Fatalf("HTTP %d, want %d: %s", response.Code, code, response.Body)
	}
}
