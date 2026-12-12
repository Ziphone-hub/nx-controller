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
	discovery            bool
}

type handler struct {
	store           *registry.Store
	inviteOnly      bool
	now             func() time.Time
	limit           limiter
	discoveryIntake limiter
	mu              sync.Mutex
	challenges      map[[32]byte]challenge
	nextCleanup     time.Time
	routes          *http.ServeMux
}

func New(store *registry.Store) http.Handler {
	return newHandler(store, time.Now)
}

// NewEnrollment exposes only per-device invites and their receipts. The
// ordinary shared LAN registration token has no access to this listener.
func NewEnrollment(store *registry.Store) http.Handler {
	return newEnrollmentHandler(store)
}

func newEnrollmentHandler(store *registry.Store) *handler {
	h := newHandler(store, time.Now)
	h.inviteOnly = true
	return h
}

// NewEnrollmentWithDiscovery exposes a public intake for requests requiring
// operator approval. Only polling uses a bearer credential on these routes.
func NewEnrollmentWithDiscovery(store *registry.Store) http.Handler {
	h := newEnrollmentHandler(store)
	h.routes.HandleFunc("POST "+regprotocol.DiscoveryChallengePath, func(w http.ResponseWriter, r *http.Request) {
		h.issueChallenge(w, r, true)
	})
	h.routes.HandleFunc("POST "+regprotocol.DiscoveryPath, func(w http.ResponseWriter, r *http.Request) {
		h.register(w, r, true)
	})
	h.routes.HandleFunc("GET "+regprotocol.DiscoveryStatusPath, func(w http.ResponseWriter, r *http.Request) {
		h.status(w, r, true)
	})
	return h
}

func newHandler(store *registry.Store, now func() time.Time) *handler {
	h := &handler{
		store: store, now: now, challenges: make(map[[32]byte]challenge),
		routes: http.NewServeMux(),
	}
	h.routes.HandleFunc("POST "+regprotocol.ChallengePath, func(w http.ResponseWriter, r *http.Request) {
		h.issueChallenge(w, r, false)
	})
	h.routes.HandleFunc("POST "+regprotocol.RegisterPath, func(w http.ResponseWriter, r *http.Request) {
		h.register(w, r, false)
	})
	h.routes.HandleFunc("GET "+regprotocol.StatusPath, func(w http.ResponseWriter, r *http.Request) {
		h.status(w, r, false)
	})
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

func (h *handler) registrationToken(w http.ResponseWriter, r *http.Request, discovery bool) ([32]byte, bool) {
	if discovery {
		if len(r.Header.Values("Authorization")) != 0 {
			failure(w, http.StatusBadRequest, "unexpected_credentials")
			return [32]byte{}, false
		}
		if !h.discoveryIntake.allowRate(r.RemoteAddr, h.now(), 12, 1, 96, 8) {
			w.Header().Set("Retry-After", "1")
			failure(w, http.StatusTooManyRequests, "rate_limited")
			return [32]byte{}, false
		}
		return [32]byte{}, true
	}
	token, ok := readBearer(w, r)
	if !ok {
		return token, false
	}
	if !h.inviteOnly {
		if err := h.store.AuthorizeRegistration(r.Context(), token); err != nil {
			storeFailure(w, err)
			return token, false
		}
	}
	return token, true
}

func (h *handler) issueChallenge(w http.ResponseWriter, r *http.Request, discovery bool) {
	token, ok := h.registrationToken(w, r, discovery)
	if !ok {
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
	if h.inviteOnly && !discovery {
		if err := h.store.AuthorizeEnrollment(r.Context(), mac, request.PublicKey, token, h.now()); err != nil {
			storeFailure(w, err)
			return
		}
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
	if !h.saveChallenge(id, token, mac, request.PublicKey, expected, discovery) {
		w.Header().Set("Retry-After", "60")
		failure(w, http.StatusServiceUnavailable, "challenge_capacity")
		return
	}
	writeJSON(w, http.StatusOK, message)
}

func (h *handler) saveChallenge(id, token [32]byte, mac, publicKey string, expected [32]byte, discovery bool) bool {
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
	h.challenges[id] = challenge{mac, publicKey, expected, token, now.Add(challengeTTL), discovery}
	return true
}

func (h *handler) claimChallenge(id, token [32]byte, discovery bool) (challenge, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	saved, ok := h.challenges[id]
	if !ok || saved.discovery != discovery || !hmac.Equal(saved.token[:], token[:]) {
		return challenge{}, false
	}
	delete(h.challenges, id)
	return saved, h.now().Before(saved.expiresAt)
}

func (h *handler) register(w http.ResponseWriter, r *http.Request, discovery bool) {
	token, ok := h.registrationToken(w, r, discovery)
	if !ok {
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
	saved, ok := h.claimChallenge(id, token, discovery)
	if !ok {
		failure(w, http.StatusConflict, "challenge_unavailable")
		return
	}
	if !hmac.Equal(regprotocol.PollProof(saved.expectedProof, poll), proof[:]) {
		failure(w, http.StatusForbidden, "invalid_proof")
		return
	}
	var result registry.RegistrationResult
	var err error
	if discovery {
		result, err = h.store.SubmitDiscovery(r.Context(), saved.mac, saved.publicKey, sha256.Sum256(poll[:]), h.now())
	} else if h.inviteOnly {
		result, err = h.store.SubmitEnrollment(r.Context(), saved.mac, saved.publicKey, token, sha256.Sum256(poll[:]), h.now())
	} else {
		result, err = h.store.SubmitRegistration(r.Context(), saved.mac, saved.publicKey, token, sha256.Sum256(poll[:]), h.now())
	}
	if err != nil {
		storeFailure(w, err)
		return
	}
	writeResult(w, result)
}

func (h *handler) status(w http.ResponseWriter, r *http.Request, discovery bool) {
	poll, ok := readBearer(w, r)
	if !ok {
		return
	}
	var result registry.RegistrationResult
	var err error
	if discovery {
		result, err = h.store.DiscoveryStatus(r.Context(), poll, h.now())
	} else if h.inviteOnly {
		result, err = h.store.EnrollmentStatus(r.Context(), poll, h.now())
	} else {
		result, err = h.store.RegistrationStatus(r.Context(), poll, h.now())
	}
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
	case errors.Is(err, registry.ErrAlreadyEnrolled):
		failure(w, http.StatusConflict, "already_enrolled")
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
