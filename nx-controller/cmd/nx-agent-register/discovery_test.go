package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"nx-controller/internal/regprotocol"
)

func TestDiscoveryProvesIdentityAndChecksTheLocalVerificationCode(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "wireguard.key")
	pollFile := filepath.Join(dir, "poll")
	device, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	controller, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(device.PublicKey().Bytes())
	code, err := regprotocol.DiscoveryVerificationCode(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, keyFile, base64.StdEncoding.EncodeToString(device.Bytes())+"\n")
	const mac = "02:22:23:24:25:26"
	challenge := regprotocol.Challenge{
		ID:        base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		ServerKey: base64.StdEncoding.EncodeToString(controller.PublicKey().Bytes()),
	}
	expires := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	pending := regprotocol.Result{
		Status: "pending", RequestID: "0102030405060708090a0b0c0d0e0f10", ExpiresAt: &expires, DiscoveryCode: code,
	}

	var mu sync.Mutex
	approved := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == regprotocol.DiscoveryChallengePath:
			var request regprotocol.ChallengeRequest
			if r.Header.Get("Authorization") != "" || json.NewDecoder(r.Body).Decode(&request) != nil ||
				request.MAC != mac || request.PublicKey != publicKey {
				t.Error("discovery challenge included unexpected credentials or identity")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(challenge)
		case r.Method == http.MethodPost && r.URL.Path == regprotocol.DiscoveryPath:
			var request regprotocol.CompleteRequest
			if r.Header.Get("Authorization") != "" || json.NewDecoder(r.Body).Decode(&request) != nil {
				t.Error("invalid discovery completion request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			poll, err := readToken(pollFile, true)
			if err != nil || poll != request.PollSecret {
				t.Error("the polling secret was not saved before submitting the proof")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			proof, err := regprotocol.Proof(controller, device.PublicKey(), challenge, mac, publicKey)
			if err == nil {
				proof, err = regprotocol.BindPoll(proof, poll)
			}
			if err != nil || request.ChallengeID != challenge.ID || request.Proof != proof {
				t.Error("discovery proof did not bind the device key and polling secret")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(pending)
		case r.Method == http.MethodGet && r.URL.Path == regprotocol.DiscoveryStatusPath:
			poll, err := readToken(pollFile, true)
			if err != nil || r.Header.Get("Authorization") != "Bearer "+poll {
				t.Error("discovery status must use the private polling token")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if approved {
				_ = json.NewEncoder(w).Encode(regprotocol.Result{Status: "registered", Address: "10.250.0.2"})
			} else {
				mismatched := pending
				mismatched.DiscoveryCode = "0000000000000000"
				if mismatched.DiscoveryCode == code {
					mismatched.DiscoveryCode = "0000000000000001"
				}
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(mismatched)
			}
		default:
			t.Error("client called a route outside discovery")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	caFile := trustFixture(t, server, dir)
	var out bytes.Buffer
	if err := run(t.Context(), []string{"discover", "-url", server.URL, "-mac", mac, "-key-file", keyFile,
		"-poll-file", pollFile, "-ca-file", caFile}, &out); err != nil {
		t.Fatal(err)
	}
	var result regprotocol.Result
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Status != "pending" || result.DiscoveryCode != code {
		t.Fatalf("unexpected discovery receipt: %v, %v", result, err)
	}
	out.Reset()
	args := []string{"discovery-status", "-url", server.URL, "-key-file", keyFile, "-poll-file", pollFile, "-ca-file", caFile}
	if err := run(t.Context(), args, &out); err == nil || out.Len() != 0 {
		t.Fatal("polling accepted a code that does not match the device key")
	}
	mu.Lock()
	approved = true
	mu.Unlock()
	if err := run(t.Context(), args, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "{\"status\":\"registered\",\"address\":\"10.250.0.2\"}\n" {
		t.Fatal("unexpected approved discovery receipt")
	}
}
