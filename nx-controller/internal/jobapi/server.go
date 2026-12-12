// Package jobapi exposes the queue only on the private service WireGuard link.
package jobapi

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"nx-controller/internal/jobapi/protocol"
	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
	"nx-controller/internal/wgconfig"
)

const (
	challengeTTL       = 20 * time.Second
	challengeSpacing   = 250 * time.Millisecond
	maxChallenges      = 500
	maxJobRequestBytes = 2048
)

type pending struct {
	id       [32]byte
	address  netip.Addr
	until    time.Time
	request  protocol.ChallengeRequest
	expected [32]byte
}

type server struct {
	store        *registry.Store
	luciIssuer   *LuCIIssuer
	now          func() time.Time
	mu           sync.Mutex
	byID         map[[32]byte]pending
	byMAC        map[string][32]byte
	issuedAt     [4096]time.Time
	luciIssuedAt [4096]time.Time
}

func New(store *registry.Store, issuer *LuCIIssuer) http.Handler {
	return &server{
		store: store, luciIssuer: issuer, now: time.Now,
		byID: make(map[[32]byte]pending), byMAC: make(map[string][32]byte),
	}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	source, err := netip.ParseAddrPort(r.RemoteAddr)
	if r.TLS == nil || err != nil || !wgconfig.IsClientAddress(source.Addr()) {
		failure(w, http.StatusForbidden, "service_access_required")
		return
	}
	if r.Method != http.MethodPost {
		failure(w, http.StatusMethodNotAllowed, "post_required")
		return
	}
	switch r.URL.Path {
	case protocol.ChallengePath:
		s.challenge(w, r, source.Addr())
	case protocol.ActionPath:
		s.action(w, r, source.Addr())
	default:
		failure(w, http.StatusNotFound, "not_found")
	}
}

func (s *server) challenge(w http.ResponseWriter, r *http.Request, source netip.Addr) {
	var request protocol.ChallengeRequest
	if !readJSON(w, r, &request) {
		return
	}
	peer, err := regprotocol.ParsePublicKey(request.PublicKey)
	if err != nil || !request.Valid() {
		failure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if request.Operation == protocol.IssueLuCI {
		if err := s.store.CheckApprovedDiscoveryIdentity(r.Context(), request.MAC, request.PublicKey, source.String()); err != nil {
			storeError(w, err)
			return
		}
		if s.luciIssuer == nil {
			failure(w, http.StatusServiceUnavailable, "luci_issuer_unavailable")
			return
		}
	} else {
		device, err := s.store.DeviceByMAC(r.Context(), request.MAC)
		if err != nil && !errors.Is(err, registry.ErrNotFound) {
			failure(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		if err != nil || device.Address != source.String() || device.PublicKey != request.PublicKey ||
			(device.Blocked && (request.Operation == protocol.Claim || request.Operation == protocol.Permit)) {
			failure(w, http.StatusForbidden, "device_rejected")
			return
		}
	}
	if !s.canIssue(source) {
		failure(w, http.StatusTooManyRequests, "retry_later")
		return
	}
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		failure(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	reply := protocol.Challenge{
		ID: protocol.EncodeProof(id), ServerKey: base64.StdEncoding.EncodeToString(private.PublicKey().Bytes()),
	}
	expected, err := protocol.Proof(private, peer, request, reply)
	if err != nil {
		failure(w, http.StatusForbidden, "device_rejected")
		return
	}
	if !s.save(pending{id, source, s.now().Add(challengeTTL), request, expected}) {
		failure(w, http.StatusTooManyRequests, "retry_later")
		return
	}
	writeJSON(w, http.StatusCreated, reply)
}

func (s *server) canIssue(source netip.Addr) bool {
	ip := source.As4()
	offset := int(ip[2])*256 + int(ip[3])
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issuedAt[offset].Add(challengeSpacing).After(now) {
		return false
	}
	s.issuedAt[offset] = now
	return true
}

func (s *server) save(challenge pending) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if id, ok := s.byMAC[challenge.request.MAC]; ok {
		delete(s.byID, id)
		delete(s.byMAC, challenge.request.MAC)
	}
	if len(s.byID) >= maxChallenges {
		for id, entry := range s.byID {
			if !entry.until.After(now) {
				delete(s.byID, id)
				delete(s.byMAC, entry.request.MAC)
			}
		}
	}
	if len(s.byID) >= maxChallenges {
		return false
	}
	s.byID[challenge.id] = challenge
	s.byMAC[challenge.request.MAC] = challenge.id
	return true
}

func (s *server) take(id [32]byte, source netip.Addr) (pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge, ok := s.byID[id]
	if !ok || challenge.address != source {
		return pending{}, false
	}
	delete(s.byID, id)
	delete(s.byMAC, challenge.request.MAC)
	return challenge, challenge.until.After(s.now())
}

func (s *server) action(w http.ResponseWriter, r *http.Request, source netip.Addr) {
	var request protocol.ActionRequest
	if !readJSON(w, r, &request) {
		return
	}
	id, err := regprotocol.DecodeSecret(request.ChallengeID)
	proof, proofErr := regprotocol.DecodeSecret(request.Proof)
	if err != nil || proofErr != nil {
		failure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	challenge, ok := s.take(id, source)
	if !ok || !hmac.Equal(challenge.expected[:], proof[:]) {
		failure(w, http.StatusForbidden, "proof_rejected")
		return
	}
	s.perform(w, r, challenge)
}

func (s *server) perform(w http.ResponseWriter, r *http.Request, challenge pending) {
	request, now := challenge.request, s.now()
	ctx := r.Context()
	if request.Operation == protocol.IssueLuCI {
		s.issueLuCICertificate(w, r, challenge)
		return
	}
	if request.Operation == protocol.Claim {
		result, err := s.store.ClaimWireGuardJobFrom(ctx, request.MAC, request.PublicKey, challenge.address.String(), now)
		if errors.Is(err, registry.ErrNoWireGuardJob) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err != nil {
			storeError(w, err)
			return
		}
		remaining := int64(0)
		if result.RollbackAt != nil {
			remaining = max(0, min(180_000, result.RollbackAt.Sub(s.now()).Milliseconds()))
		}
		writeJSON(w, http.StatusOK, struct {
			registry.WireGuardDelivery
			RemainingMS int64 `json:"remaining_ms"`
		}{result, remaining})
		return
	}
	receipt := registry.WireGuardJobReceipt{
		JobID: request.JobID, MAC: request.MAC, PublicKey: request.PublicKey,
		Attempt: request.Attempt, Address: challenge.address.String(),
	}
	var result registry.WireGuardJobTarget
	var err error
	switch request.Operation {
	case protocol.Permit:
		result, err = s.store.PermitWireGuardCommit(ctx, receipt, now)
	case protocol.Confirmed:
		result, err = s.store.ConfirmWireGuardJob(ctx, receipt, now)
	case protocol.RolledBack:
		result, err = s.store.RollbackWireGuardJob(ctx, receipt, now)
	}
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, registry.ErrWireGuardJobIdentity), errors.Is(err, registry.ErrNotFound):
		failure(w, http.StatusForbidden, "device_rejected")
	case errors.Is(err, registry.ErrWireGuardRollbackRequired):
		failure(w, http.StatusConflict, "rollback_required")
	case errors.Is(err, registry.ErrWireGuardJobState), errors.Is(err, registry.ErrWireGuardJobVersion):
		failure(w, http.StatusConflict, "job_changed")
	default:
		failure(w, http.StatusServiceUnavailable, "unavailable")
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, result any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		failure(w, http.StatusUnsupportedMediaType, "json_required")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJobRequestBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil || decoder.Decode(new(any)) != io.EOF {
		failure(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	return true
}

func failure(w http.ResponseWriter, status int, reason string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{reason})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
