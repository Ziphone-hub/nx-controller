package adminpanel

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registration"
	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
)

func TestPanelRegistrationTokenRotationPreservesExistingReceipts(t *testing.T) {
	ctx := t.Context()
	store, err := registry.Open(ctx, filepath.Join(t.TempDir(), "registry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const password = "administrator registration test password"
	credential, err := adminauth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	old := sha256.Sum256([]byte("previous registration fixture"))
	oldDigest := sha256.Sum256(old[:])
	if err := store.SetRegistrationToken(ctx, oldDigest); err != nil {
		t.Fatal(err)
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const mac = "02:00:00:00:00:42"
	key := base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	candidate := base64.StdEncoding.EncodeToString(replacement.PublicKey().Bytes())
	now := time.Now()
	device, err := store.RegisterVerified(ctx, mac, key, now)
	if err != nil {
		t.Fatal(err)
	}
	pollSecret := sha256.Sum256([]byte("distinct poll fixture"))
	pending, err := store.SubmitRegistration(ctx, mac, candidate, oldDigest, sha256.Sum256(pollSecret[:]), now)
	if err != nil || pending.Status != registry.RegistrationPending {
		t.Fatalf("pending fixture: %v", err)
	}

	handler := New(store, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, nil, nil, nil)
	const rotatePath = "/api/registrations/token/rotate"
	var cookie *http.Cookie
	var csrf string
	admin := func(method, path, body, origin string, withCSRF bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "https://panel.example"+path, strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if origin != "" {
			request.Header.Set("Origin", origin)
		}
		if cookie != nil {
			request.AddCookie(cookie)
		}
		if withCSRF {
			request.Header.Set("X-NX-CSRF", csrf)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, response.Code, want)
		}
		return response
	}
	admin("POST", rotatePath, `{"confirm":true}`, "", false, http.StatusUnauthorized)
	login := admin("POST", "/api/login", `{"password":"`+password+`"}`, "https://panel.example", false, http.StatusOK)
	cookie = login.Result().Cookies()[0]
	var session sessionReply
	if err := json.Unmarshal(login.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	csrf = session.CSRFToken
	admin("POST", rotatePath, `{"confirm":true}`, "https://panel.example", false, http.StatusForbidden)
	admin("POST", rotatePath, `{"confirm":true}`, "https://foreign.example", true, http.StatusForbidden)
	admin("POST", rotatePath, `{"confirm":false}`, "https://panel.example", true, http.StatusBadRequest)
	if err := store.AuthorizeRegistration(ctx, oldDigest); err != nil {
		t.Fatal("an unconfirmed rotation revoked the old token")
	}

	rotated := admin("POST", rotatePath, `{"confirm":true}`, "https://panel.example", true, http.StatusOK)
	if rotated.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("rotation response may be cached")
	}
	var result struct{ Token string }
	if err := json.Unmarshal(rotated.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	next, err := regprotocol.DecodeSecret(result.Token)
	if err != nil || next == old || next == ([32]byte{}) {
		t.Fatal("rotation did not issue a fresh canonical token")
	}
	if err := store.AuthorizeRegistration(ctx, sha256.Sum256(next[:])); err != nil {
		t.Fatal("new token was not committed")
	}
	if err := store.AuthorizeRegistration(ctx, next); !errors.Is(err, registry.ErrUnauthorized) {
		t.Fatal("registry accepted the raw token as its stored digest")
	}
	if err := store.AuthorizeRegistration(ctx, oldDigest); !errors.Is(err, registry.ErrUnauthorized) {
		t.Fatal("previous token is still accepted")
	}
	if persisted, err := store.DeviceByMAC(ctx, mac); err != nil || persisted != device {
		t.Fatal("token rotation changed the registered identity")
	}
	registrationAPI := registration.New(store)
	public := func(method, path, body, secret string, want int) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "https://register.example"+path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+secret)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		registrationAPI.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, response.Code, want)
		}
		return response
	}
	challenge := `{"mac":"` + mac + `","public_key":"` + key + `"}`
	public("POST", regprotocol.ChallengePath, challenge, base64.RawURLEncoding.EncodeToString(old[:]), http.StatusUnauthorized)
	public("POST", regprotocol.ChallengePath, challenge, result.Token, http.StatusOK)
	receipt := public("GET", regprotocol.StatusPath, "", base64.RawURLEncoding.EncodeToString(pollSecret[:]), http.StatusAccepted)
	var status regprotocol.Result
	if err := json.Unmarshal(receipt.Body.Bytes(), &status); err != nil || status.Status != pending.Status || status.RequestID != pending.RequestID {
		t.Fatalf("existing polling receipt changed: %v", err)
	}
	audit := admin("GET", "/api/audit", "", "", false, http.StatusOK)
	var log registry.AdminAuditList
	if err := json.Unmarshal(audit.Body.Bytes(), &log); err != nil || len(log.Entries) != 1 ||
		log.Entries[0].Action != "registration_token_rotated" || log.Entries[0].Subject != "" ||
		len(log.Entries[0].MACs) != 0 || strings.Contains(audit.Body.String(), result.Token) {
		t.Fatal("rotation audit does not contain only the action")
	}
	admin("GET", rotatePath, "", "", false, http.StatusMethodNotAllowed)
}
