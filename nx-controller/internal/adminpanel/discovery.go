package adminpanel

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
)

var (
	discoveryIDPattern   = regexp.MustCompile(`^[a-f0-9]{32}$`)
	discoveryCodePattern = regexp.MustCompile(`^[0-9A-F]{16}$`)
)

type discoverySummary struct {
	ID          string    `json:"request_id"`
	MAC         string    `json:"mac"`
	ExpiresAt   time.Time `json:"expires_at"`
	Replacement bool      `json:"replacement"`
}

func (p *panel) discoveries(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	discoveries, err := p.store.PendingDiscoveries(r.Context(), time.Now())
	if err != nil {
		storeFailure(w, err)
		return
	}
	items := make([]discoverySummary, 0, len(discoveries))
	for _, pending := range discoveries {
		items = append(items, discoverySummary{
			ID: pending.ID, MAC: pending.MAC, ExpiresAt: pending.ExpiresAt, Replacement: pending.Replacement,
		})
	}
	writeJSON(w, http.StatusOK, items)
}

func (p *panel) approveDiscovery(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	id := r.PathValue("id")
	if !discoveryIDPattern.MatchString(id) {
		failure(w, http.StatusNotFound, "discovery_not_found")
		return
	}
	var body struct {
		Code string `json:"verification_code"`
	}
	if !readJSONLimit(w, r, &body, 256) {
		return
	}
	code := strings.ToUpper(strings.TrimSpace(body.Code))
	if !discoveryCodePattern.MatchString(code) {
		failure(w, http.StatusBadRequest, "discovery_invalid_code")
		return
	}
	_, err := p.store.ApproveDiscovery(r.Context(), id, code, time.Now())
	writeDiscoveryApproval(w, err)
}

func (p *panel) acceptDiscovery(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	id := r.PathValue("id")
	if !discoveryIDPattern.MatchString(id) {
		failure(w, http.StatusNotFound, "discovery_not_found")
		return
	}
	var body struct {
		ReplaceExisting *bool `json:"replace_existing"`
	}
	if !readJSONLimit(w, r, &body, 256) {
		return
	}
	if body.ReplaceExisting == nil {
		failure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	_, err := p.store.AcceptDiscovery(r.Context(), id, *body.ReplaceExisting, time.Now())
	writeDiscoveryApproval(w, err)
}

func writeDiscoveryApproval(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		succeed(w)
	case errors.Is(err, registry.ErrNotFound):
		failure(w, http.StatusNotFound, "discovery_not_found")
	case errors.Is(err, registry.ErrUnauthorized):
		failure(w, http.StatusForbidden, "discovery_code_mismatch")
	case errors.Is(err, registry.ErrAlreadyEnrolled), errors.Is(err, registry.ErrKeyInUse):
		failure(w, http.StatusConflict, "discovery_conflict")
	default:
		storeFailure(w, err)
	}
}
