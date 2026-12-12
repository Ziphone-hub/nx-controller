package jobclient

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"nx-controller/internal/jobapi/protocol"
	"nx-controller/internal/regprotocol"
)

const (
	testMAC     = "02:00:00:00:00:04"
	testJob     = "client-fixture"
	testAttempt = "0123456789abcdef0123456789abcdef"
	testLuCICSR = "-----BEGIN CERTIFICATE REQUEST-----\nfixture\n-----END CERTIFICATE REQUEST-----\n"
)

func TestTransportAndJobReceipts(t *testing.T) {
	device := testKey(t)
	serverKey := testKey(t)
	public := base64.StdEncoding.EncodeToString(device.PublicKey().Bytes())
	jobPublic := base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes())
	var request protocol.ChallengeRequest
	var challenge protocol.Challenge
	var expected [32]byte
	var seen int
	var fixture sync.Mutex
	rollback := time.Now().Add(time.Minute).UTC()
	server := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.Lock()
		defer fixture.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasPrefix(r.Host, "10.250.0.1:") || r.TLS == nil || r.Method != http.MethodPost ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("did not use the fixed private HTTPS API")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case protocol.ChallengePath:
			request = protocol.ChallengeRequest{}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil ||
				request.PublicKey != public || request.MAC != testMAC || !request.Valid() {
				t.Error("invalid challenge request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			nonce := [32]byte{byte(seen + 1)}
			challenge = protocol.Challenge{
				ID: protocol.EncodeProof(nonce), ServerKey: base64.StdEncoding.EncodeToString(ephemeral.PublicKey().Bytes()),
			}
			expected, err = protocol.Proof(ephemeral, device.PublicKey(), request, challenge)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(challenge)
		case protocol.ActionPath:
			var action protocol.ActionRequest
			err := json.NewDecoder(r.Body).Decode(&action)
			proof, proofErr := regprotocol.DecodeSecret(action.Proof)
			if err != nil || proofErr != nil || action.ChallengeID != challenge.ID ||
				!hmac.Equal(proof[:], expected[:]) || challenge.ID == "" {
				t.Error("job action does not match the fresh proof")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			challenge.ID = ""
			seen++
			switch request.Operation {
			case protocol.Claim:
				if seen == 1 {
					remaining := int64(59400)
					json.NewEncoder(w).Encode(Delivery{
						JobID: testJob, Attempt: testAttempt, MAC: testMAC, State: "issued",
						ExpectedVersion: 4, CandidateVersion: 5, RollbackAt: &rollback, RemainingMS: &remaining,
						Payload: &Payload{Endpoint: "198.51.100.3:51820", ServerPublicKey: jobPublic},
					})
				} else {
					w.WriteHeader(http.StatusNoContent)
				}
			case protocol.Permit, protocol.Confirmed, protocol.RolledBack:
				if request.JobID != testJob || request.Attempt != testAttempt {
					t.Error("receipt for an unexpected job")
				}
				state := request.Operation
				if state == protocol.Permit {
					state = "commit_offered"
				}
				reply := map[string]any{"mac": testMAC, "state": state, "expected_version": 4, "rollback_at": rollback}
				if seen == 2 {
					reply["job_id"], reply["attempt"] = testJob, testAttempt
				}
				if seen == 4 {
					reply["attempt"] = strings.Repeat("a", 32)
				}
				json.NewEncoder(w).Encode(reply)
			case protocol.IssueLuCI:
				if request.CSRPEM != testLuCICSR || request.JobID != "" || request.Attempt != "" {
					t.Error("LuCI request did not bind the exact CSR and identity")
				}
				json.NewEncoder(w).Encode(protocol.LuCICertificateResponse{CertificatePEM: "issued fixture"})
			}
		default:
			t.Error("unexpected API path")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	client := testClient(t, device, server, "10.250.0.1")
	ctx := t.Context()
	delivery, err := client.Claim(ctx)
	if err != nil || delivery.JobID != testJob || delivery.RemainingMS == nil || *delivery.RemainingMS != 59400 {
		t.Fatalf("claim = %+v, %v", delivery, err)
	}
	if err := client.Permit(ctx, testJob, testAttempt); err != nil {
		t.Fatal(err)
	}
	if err := client.Final(ctx, testJob, testAttempt, true); err != nil {
		t.Fatal(err)
	}
	if err := client.Final(ctx, testJob, testAttempt, false); !errors.Is(err, ErrInvalidReply) {
		t.Fatalf("mismatched receipt returned %v", err)
	}
	if _, err := client.Claim(ctx); !errors.Is(err, ErrNoJob) {
		t.Fatalf("idle claim returned %v", err)
	}
	if cert, err := client.IssueLuCI(ctx, testLuCICSR); err != nil || cert != "issued fixture" {
		t.Fatalf("LuCI issue returned %q, %v", cert, err)
	}
}

func TestRejectsInvalidResponses(t *testing.T) {
	for _, tt := range []struct {
		name string
		san  string
		code int
		body string
		want error
	}{
		{"wrong IP certificate", "127.0.0.1", http.StatusCreated, "", ErrUnavailable},
		{"redirect", "10.250.0.1", http.StatusTemporaryRedirect, "", ErrUnavailable},
		{"oversize", "10.250.0.1", http.StatusCreated, strings.Repeat(" ", maxReplyBytes+1), ErrInvalidReply},
		{"bad base64", "10.250.0.1", http.StatusCreated, `{"id":"invalid","server_key":"invalid"}`, ErrInvalidReply},
		{"rollback required", "10.250.0.1", http.StatusConflict, `{"error":"rollback_required"}`, ErrRollbackRequired},
		{"job changed", "10.250.0.1", http.StatusConflict, `{"error":"job_changed"}`, ErrJobChanged},
		{"unrecognized conflict", "10.250.0.1", http.StatusConflict, `{"error":"unrelated"}`, ErrInvalidReply},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := testClient(t, testKey(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != protocol.ChallengePath || tt.san != "10.250.0.1" {
					t.Error("request reached an invalid server or followed a redirect")
				}
				w.Header().Set("Content-Type", "application/json")
				if tt.code == http.StatusTemporaryRedirect {
					w.Header().Set("Location", "/different-path")
				}
				w.WriteHeader(tt.code)
				_, _ = w.Write([]byte(tt.body))
			}), tt.san)
			_, err := client.Claim(t.Context())
			if !errors.Is(err, tt.want) {
				t.Fatalf("claim returned %v, want %v", err, tt.want)
			}
		})
	}
}

func TestDeliveryRequiresBoundedRemainingTime(t *testing.T) {
	client := &Client{mac: testMAC}
	until := time.Now().Add(time.Minute)
	payload := &Payload{
		Endpoint:        "198.51.100.3:51820",
		ServerPublicKey: base64.StdEncoding.EncodeToString(testKey(t).PublicKey().Bytes()),
	}
	delivery := Delivery{
		MAC: testMAC, JobID: testJob, State: "issued", Attempt: testAttempt, ExpectedVersion: 4,
		CandidateVersion: 5, RollbackAt: &until, Payload: payload,
	}
	if client.validDelivery(delivery) {
		t.Fatal("accepted delivery without remaining_ms")
	}
	for _, value := range []int64{-1, 0, maxLeaseMS, maxLeaseMS + 1} {
		delivery.RemainingMS = &value
		if client.validDelivery(delivery) != (value >= 0 && value <= maxLeaseMS) {
			t.Fatalf("unexpected validation for %d ms", value)
		}
	}
}

func testKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private
}

func testClient(t *testing.T, private *ecdh.PrivateKey, handler http.Handler, san string) *Client {
	t.Helper()
	public, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP(san)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: signingKey}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	addr := server.Listener.Addr().(*net.TCPAddr)
	client, err := New(netip.MustParseAddr("10.250.0.4"), uint16(addr.Port),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), testMAC, private)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	dialer := &net.Dialer{}
	client.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, requested string) (net.Conn, error) {
		if requested != netip.AddrPortFrom(netip.MustParseAddr("10.250.0.1"), uint16(addr.Port)).String() {
			t.Error("dialed the wrong queue address")
			return nil, ErrUnavailable
		}
		return dialer.DialContext(ctx, network, addr.String())
	}
	return client
}
