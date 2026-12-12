package jobapi

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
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

func testLuCIIssuer(t *testing.T, now time.Time) *LuCIIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LuCI test issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(500 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	cert, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewLuCIIssuer(tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key}, now)
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func testLuCICSR(t *testing.T, addresses ...string) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Ignored client name"}}
	for _, address := range addresses {
		request.IPAddresses = append(request.IPAddresses, net.ParseIP(address).To4())
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, request, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), key
}

func TestLuCICertificateUsesApprovedDiscoveryAndAuthenticatedAddress(t *testing.T) {
	ctx := t.Context()
	store, err := registry.Open(ctx, filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC().Truncate(time.Second)
	issuer := testLuCIIssuer(t, now)
	handler := New(store, issuer).(*server)
	handler.now = func() time.Time { return now }
	mac := "02:00:00:00:00:09"
	makeDiscovery := func(counter byte) (*ecdh.PrivateKey, string, string) {
		t.Helper()
		wireGuard, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publicKey := base64.StdEncoding.EncodeToString(wireGuard.PublicKey().Bytes())
		_, err = store.SubmitDiscovery(ctx, mac, publicKey, [32]byte{counter}, now)
		if err != nil {
			t.Fatal(err)
		}
		requests, err := store.PendingDiscoveries(ctx, now)
		if err != nil || len(requests) != 1 {
			t.Fatalf("pending discoveries: %v, %v", requests, err)
		}
		return wireGuard, publicKey, requests[0].ID
	}
	call := func(scheme, address, path string, value any, want int, result any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, scheme+"://controller.test"+path, bytes.NewReader(data))
		request.RemoteAddr = net.JoinHostPort(address, "51515")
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
	signed := func(request protocol.ChallengeRequest, reply protocol.Challenge, key *ecdh.PrivateKey) protocol.ActionRequest {
		t.Helper()
		serverKey, err := regprotocol.ParsePublicKey(reply.ServerKey)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := protocol.Proof(key, serverKey, request, reply)
		if err != nil {
			t.Fatal(err)
		}
		return protocol.ActionRequest{ChallengeID: reply.ID, Proof: protocol.EncodeProof(proof)}
	}
	const address = "10.250.0.2"
	private, public, first := makeDiscovery(1)
	csr, clientKey := testLuCICSR(t, address)
	issue := protocol.ChallengeRequest{MAC: mac, PublicKey: public, Operation: protocol.IssueLuCI, CSRPEM: csr}
	call("https", address, protocol.ChallengePath, issue, http.StatusForbidden, nil)
	if _, err := store.AcceptDiscovery(ctx, first, false, now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(7 * 24 * time.Hour)
	call("http", address, protocol.ChallengePath, issue, http.StatusForbidden, nil)
	call("https", "10.250.0.3", protocol.ChallengePath, issue, http.StatusForbidden, nil)
	handler.luciIssuer = nil
	call("https", address, protocol.ChallengePath, issue, http.StatusServiceUnavailable, nil)
	handler.luciIssuer = issuer
	challenge := func(request protocol.ChallengeRequest) protocol.Challenge {
		t.Helper()
		now = now.Add(time.Second)
		var reply protocol.Challenge
		call("https", address, protocol.ChallengePath, request, http.StatusCreated, &reply)
		return reply
	}
	tampered := issue
	tampered.CSRPEM, _ = testLuCICSR(t, address)
	call("https", address, protocol.ActionPath, signed(tampered, challenge(issue), private), http.StatusForbidden, nil)
	crossAddress := issue
	crossAddress.CSRPEM, _ = testLuCICSR(t, address, "192.168.11.1")
	call("https", address, protocol.ActionPath, signed(crossAddress, challenge(crossAddress), private), http.StatusBadRequest, nil)
	action := signed(issue, challenge(issue), private)
	var response protocol.LuCICertificateResponse
	call("https", address, protocol.ActionPath, action, http.StatusOK, &response)
	call("https", address, protocol.ActionPath, action, http.StatusForbidden, nil)
	block, rest := pem.Decode([]byte(response.CertificatePEM))
	if block == nil || len(rest) != 0 {
		t.Fatal("response does not contain one certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer.ca)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: address, Roots: pool, CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "Netis NX31 LuCI" || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != address || len(leaf.DNSNames) != 0 ||
		!clientKey.PublicKey.Equal(leaf.PublicKey) || !leaf.NotAfter.Equal(now.Add(luciCertificateLifetime)) {
		t.Fatal("unexpected issued certificate policy")
	}
	call("https", address, protocol.ActionPath, signed(issue, challenge(issue), private), http.StatusTooManyRequests, nil)
	queued := signed(issue, challenge(issue), private)
	if err := store.SetDeviceBlocked(ctx, mac, true); err != nil {
		t.Fatal(err)
	}
	call("https", address, protocol.ChallengePath, issue, http.StatusForbidden, nil)
	call("https", address, protocol.ActionPath, queued, http.StatusForbidden, nil)
	if err := store.SetDeviceBlocked(ctx, mac, false); err != nil {
		t.Fatal(err)
	}
	queued = signed(issue, challenge(issue), private)
	newPrivate, newPublic, newRequest := makeDiscovery(2)
	if _, err := store.AcceptDiscovery(ctx, newRequest, true, now); err != nil {
		t.Fatal(err)
	}
	call("https", address, protocol.ChallengePath, issue, http.StatusForbidden, nil)
	call("https", address, protocol.ActionPath, queued, http.StatusForbidden, nil)
	now = now.Add(time.Minute)
	issue.PublicKey = newPublic
	call("https", address, protocol.ActionPath, signed(issue, challenge(issue), newPrivate), http.StatusOK, nil)
	queued = signed(issue, challenge(issue), newPrivate)
	if err := store.Delete(ctx, mac); err != nil {
		t.Fatal(err)
	}
	call("https", address, protocol.ActionPath, queued, http.StatusForbidden, nil)
}
