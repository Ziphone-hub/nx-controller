package registration

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
)

func TestEnrollmentAuthenticatesOneDeviceAndRetriesReceiptAfterRestart(t *testing.T) {
	const mac = "02:1c:55:71:22:13"
	path := filepath.Join(t.TempDir(), "registry.db")
	store, err := registry.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Now().UTC()
	h := NewEnrollment(store).(*handler)
	h.now = func() time.Time { return now }
	token, legacyToken := randomSecret(t), changeToken(t, store)
	raw, err := regprotocol.DecodeSecret(token)
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	pub := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	if err := store.IssueEnrollment(t.Context(), mac, pub, sha256.Sum256(raw[:]), now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	begin(t, h, legacyToken, mac, key, http.StatusUnauthorized)
	begin(t, h, token, "02:1c:55:71:22:14", key, http.StatusUnauthorized)
	begin(t, h, token, mac, newKey(t), http.StatusUnauthorized)
	begin(t, newHandler(store, time.Now), token, mac, key, http.StatusUnauthorized)
	request := prepare(t, h, token, mac, key)
	result := complete(t, h, token, request, http.StatusOK)
	if result.Status != "registered" || result.Address != "10.250.0.2" {
		t.Fatalf("unexpected enrollment result: %+v", result)
	}
	begin(t, h, token, mac, key, http.StatusUnauthorized)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := registry.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restarted := NewEnrollment(reopened).(*handler)
	assertStatus(t, call(restarted, http.MethodGet, regprotocol.StatusPath, request.PollSecret, nil), http.StatusOK)
	assertStatus(t, call(newHandler(reopened, time.Now), http.MethodGet, regprotocol.StatusPath, request.PollSecret, nil), http.StatusNotFound)
	peers, err := reopened.EnrollmentPeers(t.Context())
	if err != nil || len(peers) != 1 || peers[0].PublicKey != pub || peers[0].Address != result.Address {
		t.Fatalf("expected one new peer: %+v, %v", peers, err)
	}
}
