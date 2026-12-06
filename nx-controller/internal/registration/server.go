// Package registration exposes only the public HTTPS registration routes.
package registration

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
)

const (
	challengeTTL  = 2 * time.Minute
	maxChallenges = 2048
)

type challenge struct {
	mac, publicKey       string
	expectedProof, token [32]byte
	expiresAt            time.Time
}

type handler struct {
	store       *registry.Store
	now         func() time.Time
	limit       limiter
	mu          sync.Mutex
	challenges  map[[32]byte]challenge
	nextCleanup time.Time
	routes      *http.ServeMux
}

func New(store *registry.Store) http.Handler {
	return newHandler(store, time.Now)
}

func newHandler(store *registry.Store, now func() time.Time) *handler {
	h := &handler{
		store: store, now: now, challenges: make(map[[32]byte]challenge),
		routes: http.NewServeMux(),
	}
	h.routes.HandleFunc("POST "+regprotocol.ChallengePath, h.issueChallenge)
	h.routes.HandleFunc("POST "+regprotocol.RegisterPath, h.register)
	h.routes.HandleFunc("GET "+regprotocol.StatusPath, h.status)
	return h
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.TLS == nil {
		failure(w, http.StatusBadRequest, "https_required")
		return
	}
	if !h.limit.allow(r.RemoteAddr, h.now()) {
		w.Header().Set("Retry-After", "1")
		failure(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	h.routes.ServeHTTP(w, r)
}

func (h *handler) issueChallenge(w http.ResponseWriter, r *http.Request) {
	token, ok := readBearer(w, r)
	if !ok {
		return
	}
	if err := h.store.AuthorizeRegistration(r.Context(), token); err != nil {
		storeFailure(w, err)
		return
	}
	var request regprotocol.ChallengeRequest
	if !readJSON(w, r, &request) {
		return
	}
	mac, err := regprotocol.CanonicalMAC(request.MAC)
	if err != nil {
		failure(w, http.StatusBadRequest, "invalid_mac")
		return
	}
	publicKey, err := regprotocol.ParsePublicKey(request.PublicKey)
	if err != nil {
		failure(w, http.StatusBadRequest, "invalid_public_key")
		return
	}
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		failure(w, http.StatusInternalServerError, "internal_error")
		return
	}
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		failure(w, http.StatusInternalServerError, "internal_error")
		return
	}
	message := regprotocol.Challenge{
		ID:        base64.RawURLEncoding.EncodeToString(id[:]),
		ServerKey: base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()),
	}
	proof, err := regprotocol.Proof(privateKey, publicKey, message, mac, request.PublicKey)
	if err != nil {
		failure(w, http.StatusBadRequest, "invalid_public_key")
		return
	}
	expected, err := regprotocol.DecodeSecret(proof)
	if err != nil {
		failure(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if !h.saveChallenge(id, token, mac, request.PublicKey, expected) {
		w.Header().Set("Retry-After", "60")
		failure(w, http.StatusServiceUnavailable, "challenge_capacity")
		return
	}
	writeJSON(w, http.StatusOK, message)
}

func (h *handler) saveChallenge(id, token [32]byte, mac, publicKey string, expected [32]byte) bool {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if !now.Before(h.nextCleanup) {
		for key, saved := range h.challenges {
			if !now.Before(saved.expiresAt) {
				delete(h.challenges, key)
			}
		}
		h.nextCleanup = now.Add(time.Second)
	}
	if _, exists := h.challenges[id]; exists || len(h.challenges) >= maxChallenges {
		return false
	}
	h.challenges[id] = challenge{mac, publicKey, expected, token, now.Add(challengeTTL)}
	return true
}

func (h *handler) claimChallenge(id, token [32]byte) (challenge, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	saved, ok := h.challenges[id]
	if !ok || !hmac.Equal(saved.token[:], token[:]) {
		return challenge{}, false
	}
	delete(h.challenges, id)
	return saved, h.now().Before(saved.expiresAt)
}

func (h *handler) register(w http.ResponseWriter, r *http.Request) {
	token, ok := readBearer(w, r)
	if !ok {
		return
	}
	if err := h.store.AuthorizeRegistration(r.Context(), token); err != nil {
		storeFailure(w, err)
		return
	}
	var request regprotocol.CompleteRequest
	if !readJSON(w, r, &request) {
		return
	}
	id, idErr := regprotocol.DecodeSecret(request.ChallengeID)
	proof, proofErr := regprotocol.DecodeSecret(request.Proof)
	poll, pollErr := regprotocol.DecodeSecret(request.PollSecret)
	if idErr != nil || proofErr != nil || pollErr != nil || poll == ([32]byte{}) || sha256.Sum256(poll[:]) == token {
		failure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	saved, ok := h.claimChallenge(id, token)
	if !ok {
		failure(w, http.StatusConflict, "challenge_unavailable")
		return
	}
	if !hmac.Equal(regprotocol.PollProof(saved.expectedProof, poll), proof[:]) {
		failure(w, http.StatusForbidden, "invalid_proof")
		return
	}
	result, err := h.store.SubmitRegistration(r.Context(), saved.mac, saved.publicKey, token, sha256.Sum256(poll[:]), h.now())
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeResult(w, result)
}

func (h *handler) status(w http.ResponseWriter, r *http.Request) {
	poll, ok := readBearer(w, r)
	if !ok {
		return
	}
	result, err := h.store.RegistrationStatus(r.Context(), poll, h.now())
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeResult(w, result)
}

func readBearer(w http.ResponseWriter, r *http.Request) ([32]byte, bool) {
	values := r.Header.Values("Authorization")
	if len(values) == 1 {
		scheme, value, found := strings.Cut(values[0], " ")
		if found && strings.EqualFold(scheme, "Bearer") {
			raw, err := regprotocol.DecodeSecret(value)
			if err == nil && raw != ([32]byte{}) {
				return sha256.Sum256(raw[:]), true
			}
		}
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	failure(w, http.StatusUnauthorized, "invalid_credentials")
	return [32]byte{}, false
}

func readJSON(w http.ResponseWriter, r *http.Request, dest any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		failure(w, http.StatusUnsupportedMediaType, "json_required")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil || decoder.Decode(new(any)) != io.EOF {
		failure(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	return true
}

func writeResult(w http.ResponseWriter, result registry.RegistrationResult) {
	code := http.StatusOK
	if result.Status == "pending" {
		code = http.StatusAccepted
	}
	writeJSON(w, code, result)
}

func storeFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, registry.ErrUnauthorized):
		w.Header().Set("WWW-Authenticate", "Bearer")
		failure(w, http.StatusUnauthorized, "invalid_credentials")
	case errors.Is(err, registry.ErrNotFound):
		failure(w, http.StatusNotFound, "registration_not_found")
	case errors.Is(err, registry.ErrInvalidMAC), errors.Is(err, registry.ErrInvalidPublicKey):
		failure(w, http.StatusBadRequest, "invalid_identity")
	case errors.Is(err, registry.ErrKeyInUse):
		failure(w, http.StatusConflict, "key_in_use")
	case errors.Is(err, registry.ErrPollSecretInUse):
		failure(w, http.StatusConflict, "poll_secret_in_use")
	case errors.Is(err, registry.ErrCapacity), errors.Is(err, registry.ErrPendingCapacity):
		failure(w, http.StatusServiceUnavailable, "registration_capacity")
	default:
		failure(w, http.StatusInternalServerError, "internal_error")
	}
}

func failure(w http.ResponseWriter, code int, message string) {
	writeJSON(w, code, regprotocol.Failure{Error: message})
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
