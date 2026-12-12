package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/adminpanel"
	"nx-controller/internal/registration"
	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
)

func TestOneClickDiscoveryReconcilesFreshAndReinstalledNetis(t *testing.T) {
	ctx := t.Context()
	store, err := registry.Open(ctx, filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const adminPassword = "test administrator passphrase"
	credential, err := adminauth.HashPassword(adminPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	wan := httptest.NewTLSServer(registration.NewEnrollmentWithDiscovery(store))
	defer wan.Close()
	lan := httptest.NewTLSServer(adminpanel.New(
		store, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, nil, nil, nil))
	defer lan.Close()
	lanClient := lan.Client()
	lanClient.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	var csrf string
	request := func(client *http.Client, origin, method, path, poll string, body, result any, want int) {
		t.Helper()
		var payload io.Reader
		if body != nil {
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			payload = bytes.NewReader(encoded)
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+path, payload)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", origin)
		}
		if origin == lan.URL && csrf != "" {
			req.Header.Set("X-NX-CSRF", csrf)
		}
		if poll != "" {
			req.Header.Set("Authorization", "Bearer "+poll)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, response.StatusCode, want)
		}
		if result != nil {
			if err := json.NewDecoder(response.Body).Decode(result); err != nil {
				t.Fatal(err)
			}
		}
	}

	var login struct {
		CSRFToken string `json:"csrf_token"`
	}
	request(lanClient, lan.URL, http.MethodPost, "/api/login", "",
		map[string]string{"password": adminPassword}, &login, http.StatusOK)
	csrf = login.CSRFToken
	if csrf == "" {
		t.Fatal("administrator did not receive a CSRF token")
	}

	const (
		firstMAC  = "02:37:05:29:00:11"
		secondMAC = "02:37:05:29:00:12"
	)
	discover := func(mac string) (publicKey, poll string, pending regprotocol.Result) {
		t.Helper()
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publicKey = base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
		var challenge regprotocol.Challenge
		request(wan.Client(), wan.URL, http.MethodPost, regprotocol.DiscoveryChallengePath, "",
			regprotocol.ChallengeRequest{MAC: mac, PublicKey: publicKey}, &challenge, http.StatusOK)
		serverKey, err := regprotocol.ParsePublicKey(challenge.ServerKey)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := regprotocol.Proof(private, serverKey, challenge, mac, publicKey)
		if err != nil {
			t.Fatal(err)
		}
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			t.Fatal(err)
		}
		poll = base64.RawURLEncoding.EncodeToString(secret[:])
		proof, err = regprotocol.BindPoll(proof, poll)
		if err != nil {
			t.Fatal(err)
		}
		request(wan.Client(), wan.URL, http.MethodPost, regprotocol.DiscoveryPath, "",
			regprotocol.CompleteRequest{ChallengeID: challenge.ID, Proof: proof, PollSecret: poll},
			&pending, http.StatusAccepted)
		if pending.RequestID == "" || pending.Address != "" {
			t.Fatal("a pending request had an address or no request ID")
		}
		return publicKey, poll, pending
	}
	accept := func(mac string, pending regprotocol.Result, replaces bool) {
		t.Helper()
		var queue []registry.PendingDiscovery
		request(lanClient, lan.URL, http.MethodGet, "/api/discoveries", "", nil, &queue, http.StatusOK)
		if len(queue) != 1 || queue[0].ID != pending.RequestID || queue[0].MAC != mac ||
			queue[0].Replacement != replaces {
			t.Fatalf("unexpected discovery queue: %+v", queue)
		}
		request(lanClient, lan.URL, http.MethodPost, "/api/discoveries/"+pending.RequestID+"/accept", "",
			map[string]bool{"replace_existing": replaces}, nil, http.StatusOK)
	}

	managementAddress := func(mac, want string) {
		t.Helper()
		var result struct {
			Address string `json:"address"`
		}
		request(lanClient, lan.URL, http.MethodGet, "/api/devices/"+mac+"/management", "", nil, &result, http.StatusOK)
		if result.Address != want {
			t.Fatalf("management address for %s: got %q, want %q", mac, result.Address, want)
		}
	}

	firstKey, firstPoll, firstRequest := discover(firstMAC)
	request(wan.Client(), wan.URL, http.MethodGet, regprotocol.DiscoveryStatusPath, firstPoll, nil, nil, http.StatusAccepted)
	peers, err := store.EnrollmentPeers(ctx)
	if err != nil || len(peers) != 0 {
		t.Fatalf("pending Netis entered the WireGuard plan: %v", err)
	}
	accept(firstMAC, firstRequest, false)
	var firstReceipt regprotocol.Result
	request(wan.Client(), wan.URL, http.MethodGet, regprotocol.DiscoveryStatusPath, firstPoll, nil, &firstReceipt, http.StatusOK)
	peers, err = store.EnrollmentPeers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base := testEnrollmentPlan()
	base.Peers = nil
	active, err := enrollmentPeerPlan(base, base, peers)
	if err != nil || len(active.Peers) != 1 || active.Peers[0].PublicKey != firstKey ||
		active.Peers[0].AllowedIP != firstReceipt.Address+"/32" {
		t.Fatalf("admission did not assign the initial peer: %v", err)
	}

	secondKey, secondPoll, secondRequest := discover(secondMAC)
	request(wan.Client(), wan.URL, http.MethodGet, regprotocol.DiscoveryStatusPath, secondPoll, nil, nil, http.StatusAccepted)
	peers, err = store.EnrollmentPeers(ctx)
	if err != nil || len(peers) != 1 || peers[0].PublicKey != firstKey {
		t.Fatalf("pending second Netis changed the WireGuard plan: %v", err)
	}
	accept(secondMAC, secondRequest, false)
	var secondReceipt regprotocol.Result
	request(wan.Client(), wan.URL, http.MethodGet, regprotocol.DiscoveryStatusPath, secondPoll, nil, &secondReceipt, http.StatusOK)
	if firstReceipt.Address != "10.250.0.2" || secondReceipt.Address != "10.250.0.3" {
		t.Fatalf("unexpected distinct device addresses: %q, %q", firstReceipt.Address, secondReceipt.Address)
	}
	managementAddress(firstMAC, firstReceipt.Address)
	managementAddress(secondMAC, secondReceipt.Address)
	peers, err = store.EnrollmentPeers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	active, err = enrollmentPeerPlan(active, active, peers)
	if err != nil || len(active.Peers) != 2 || active.Peers[0].PublicKey != firstKey ||
		active.Peers[1].PublicKey != secondKey || active.Peers[1].AllowedIP != secondReceipt.Address+"/32" {
		t.Fatalf("admission did not preserve the first peer and add the second: %v", err)
	}

	freshKey, freshPoll, freshRequest := discover(firstMAC)
	request(wan.Client(), wan.URL, http.MethodGet, regprotocol.DiscoveryStatusPath, freshPoll, nil, nil, http.StatusAccepted)
	device, err := store.DeviceByMAC(ctx, firstMAC)
	if err != nil || device.PublicKey != firstKey {
		t.Fatalf("reinstallation changed the identity before approval: %v", err)
	}
	accept(firstMAC, freshRequest, true)
	var freshReceipt regprotocol.Result
	request(wan.Client(), wan.URL, http.MethodGet, regprotocol.DiscoveryStatusPath, freshPoll, nil, &freshReceipt, http.StatusOK)
	request(wan.Client(), wan.URL, http.MethodGet, regprotocol.DiscoveryStatusPath, firstPoll, nil, nil, http.StatusNotFound)
	peers, err = store.EnrollmentPeers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := enrollmentPeerPlan(active, active, peers)
	if err != nil || len(plan.Peers) != 2 || plan.Peers[0].PublicKey != freshKey ||
		plan.Peers[0].AllowedIP != active.Peers[0].AllowedIP || freshReceipt.Address != firstReceipt.Address ||
		plan.Peers[1] != active.Peers[1] {
		t.Fatalf("approval did not rotate only the reinstalled peer at its original address: %v", err)
	}
	managementAddress(firstMAC, firstReceipt.Address)
	managementAddress(secondMAC, secondReceipt.Address)
}
