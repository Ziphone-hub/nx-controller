package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nx-controller/internal/regprotocol"
)

func writeFixture(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func trustFixture(t *testing.T, server *httptest.Server, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "ca.pem")
	writeFixture(t, path, string(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	})))
	return path
}

func TestRegisterRetainsPollSecretForRetry(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "wireguard.key")
	tokenFile := filepath.Join(dir, "token")
	pollFile := filepath.Join(dir, "poll")
	deviceKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	writeFixture(t, keyFile, base64.StdEncoding.EncodeToString(deviceKey.Bytes())+"\n")
	writeFixture(t, tokenFile, token+"\n")

	const mac = "02:22:23:24:25:26"
	publicKey := base64.StdEncoding.EncodeToString(deviceKey.PublicKey().Bytes())
	challenge := regprotocol.Challenge{
		ID:        base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
		ServerKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
	}
	expires := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	pending := regprotocol.Result{
		Status: "pending", RequestID: "0102030405060708090a0b0c0d0e0f10", ExpiresAt: &expires,
	}
	var mu sync.Mutex
	var firstPoll string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == regprotocol.ChallengePath:
			var request regprotocol.ChallengeRequest
			if r.Header.Get("Authorization") != "Bearer "+token ||
				json.NewDecoder(r.Body).Decode(&request) != nil || request.MAC != mac || request.PublicKey != publicKey {
				t.Error("challenge did not contain the expected device identity and credentials")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(challenge)
		case r.Method == http.MethodPost && r.URL.Path == regprotocol.RegisterPath:
			var request regprotocol.CompleteRequest
			if r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&request) != nil {
				t.Error("invalid completion request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			poll, err := readToken(pollFile, true)
			if err != nil || poll != request.PollSecret || poll == token {
				t.Error("completion did not use a polling secret already saved privately")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			proof, err := regprotocol.Proof(serverKey, deviceKey.PublicKey(), challenge, mac, publicKey)
			if err == nil {
				proof, err = regprotocol.BindPoll(proof, poll)
			}
			if err != nil || request.ChallengeID != challenge.ID || request.Proof != proof {
				t.Error("completion proof does not bind the device key and polling secret")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if firstPoll == "" {
				firstPoll = poll
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if poll != firstPoll {
				t.Error("retry replaced the polling secret")
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(pending)
		case r.Method == http.MethodGet && r.URL.Path == regprotocol.StatusPath:
			if firstPoll == "" || r.Header.Get("Authorization") != "Bearer "+firstPoll {
				t.Error("status did not use the polling secret")
			}
			_ = json.NewEncoder(w).Encode(regprotocol.Result{Status: "registered", Address: "10.250.0.2"})
		default:
			t.Error("client called an unexpected route")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	caFile := trustFixture(t, server, dir)
	args := []string{"register", "-url", server.URL, "-mac", mac, "-key-file", keyFile,
		"-token-file", tokenFile, "-poll-file", pollFile, "-ca-file", caFile}
	var out bytes.Buffer
	if err := run(context.Background(), args, &out); err == nil || !strings.Contains(err.Error(), "polling secret retained") || out.Len() != 0 {
		t.Fatal("completion failure must retain the polling secret without emitting a result")
	}
	if err := run(context.Background(), args, &out); err != nil {
		t.Fatal(err)
	}
	savedPoll, err := readToken(pollFile, true)
	if err != nil {
		t.Fatal(err)
	}
	var result regprotocol.Result
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Status != pending.Status ||
		result.RequestID != pending.RequestID || strings.Contains(out.String(), savedPoll) || strings.Contains(out.String(), token) {
		t.Fatal("retry did not return only the registration status")
	}
	out.Reset()
	args = []string{"status", "-url", server.URL, "-poll-file", pollFile, "-ca-file", caFile}
	if err := run(context.Background(), args, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "{\"status\":\"registered\",\"address\":\"10.250.0.2\"}\n" {
		t.Fatal("unexpected registration status JSON")
	}
}

func TestStatusRefusesRedirectAndUntrustedTLS(t *testing.T) {
	dir := t.TempDir()
	pollFile := filepath.Join(dir, "poll")
	writeFixture(t, pollFile, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != regprotocol.StatusPath {
			t.Error("client followed the redirect")
			return
		}
		http.Redirect(w, r, "/redirected", http.StatusFound)
	}))
	defer server.Close()
	args := []string{"status", "-url", server.URL, "-poll-file", pollFile}
	var out bytes.Buffer
	if err := run(context.Background(), args, &out); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatal("client accepted an untrusted TLS certificate")
	}
	caFile := trustFixture(t, server, dir)
	if err := run(context.Background(), append(args, "-ca-file", caFile), &out); err == nil ||
		!strings.Contains(err.Error(), "redirect refused") || out.Len() != 0 {
		t.Fatal("client did not reject a controller redirect")
	}
}

func TestPollingExitStatusDistinguishesExpiration(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
		want        int
	}{
		{"expired", http.StatusNotFound, "application/json", `{"error":"registration_not_found"}`, 3},
		{"missing route", http.StatusNotFound, "text/plain", "not found", 4},
		{"other API error", http.StatusNotFound, "application/json", `{"error":"other"}`, 4},
		{"rate limit", http.StatusTooManyRequests, "application/json", `{"error":"rate_limited"}`, 1},
		{"server failure", http.StatusServiceUnavailable, "application/json", `{"error":"unavailable"}`, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			dir := t.TempDir()
			ca := trustFixture(t, server, dir)
			api, err := newAPI(server.URL, ca)
			if err != nil {
				t.Fatal(err)
			}
			defer api.client.CloseIdleConnections()
			var result regprotocol.Result
			err = api.call(t.Context(), http.MethodGet, regprotocol.StatusPath, "test-secret", nil, &result)
			if err == nil || exitStatus(err) != tt.want {
				t.Fatalf("exit status = %d, want %d (error %v)", exitStatus(err), tt.want, err)
			}
		})
	}
}

func TestPollFileRejectsUnsafeExistingPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "poll")
	target := filepath.Join(dir, "other")
	value := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	writeFixture(t, target, value)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := preparePollSecret(path); err == nil {
		t.Fatal("polling secret accepted a symbolic link")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, value)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := preparePollSecret(path); err == nil {
		t.Fatal("polling secret accepted an exposed file")
	}
	if contents, err := os.ReadFile(path); err != nil || string(contents) != value {
		t.Fatal("polling secret modified the existing file")
	}
}
