package adminpanel

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"time"

	"nx-controller/internal/adminauth"
)

func (p *panel) rotateRegistrationToken(w http.ResponseWriter, r *http.Request, _ string, _ adminauth.Session) {
	var request struct {
		Confirm bool `json:"confirm"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	if !request.Confirm {
		failure(w, http.StatusBadRequest, "token_confirmation_required")
		return
	}
	var secret [32]byte
	defer clear(secret[:])
	if _, err := rand.Read(secret[:]); err != nil || secret == ([32]byte{}) {
		failure(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if err := p.store.RotateRegistrationToken(r.Context(), sha256.Sum256(secret[:]), time.Now()); err != nil {
		storeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Token string `json:"token"`
	}{base64.RawURLEncoding.EncodeToString(secret[:])})
}
