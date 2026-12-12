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
	"nx-controller/internal/registry"
)

func TestPanelApprovesDiscoveryWithCodeOrExplicitAdminAction(t *testing.T) {
	ctx := t.Context()
	store, err := registry.Open(ctx, filepath.Join(t.TempDir(), "registry.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const password = "administrator discovery test password"
	credential, err := adminauth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}

	const mac = "02:00:00:00:00:3a"
	newKey := func() string {
		t.Helper()
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	}
	key := newKey()
	digest := sha256.Sum256([]byte("discovery polling fixture"))
	pending, err := store.SubmitDiscovery(ctx, mac, key, digest, time.Now())
	if err != nil || pending.Status != registry.RegistrationPending || pending.DiscoveryCode == "" {
		t.Fatalf("create pending discovery: %v", err)
	}

	handler := New(store, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, nil, nil, nil)
	const origin = "https://panel.example"
	var cookie *http.Cookie
	var csrf string
	request := func(method, path, body string, csrfToken string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if csrfToken != "" {
			r.Header.Set("X-NX-CSRF", csrfToken)
		}
		log := httptest.NewRecorder()
		handler.ServeHTTP(log, r)
		if log.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, log.Code, want)
		}
		return log
	}

	const path = "/api/discoveries"
	approvePath := path + "/" + pending.RequestID + "/approve"
	acceptPath := path + "/" + pending.RequestID + "/accept"
	validBody := `{"verification_code":"` + strings.ToLower(pending.DiscoveryCode) + `"}`
	request("GET", path, "", "", http.StatusUnauthorized)
	request("POST", approvePath, validBody, "", http.StatusUnauthorized)
	request("POST", acceptPath, `{"replace_existing":false}`, "", http.StatusUnauthorized)
	login := request("POST", "/api/login", `{"password":"`+password+`"}`, "", http.StatusOK)
	cookie = login.Result().Cookies()[0]
	var session sessionReply
	if err := json.Unmarshal(login.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	csrf = session.CSRFToken

	list := request("GET", path, "", "", http.StatusOK)
	var items []discoverySummary
	if err := json.Unmarshal(list.Body.Bytes(), &items); err != nil || len(items) != 1 ||
		items[0].ID != pending.RequestID || items[0].MAC != mac || items[0].ExpiresAt.IsZero() || items[0].Replacement {
		t.Fatalf("expected one pending device: %v", err)
	}
	if body := list.Body.String(); strings.Contains(body, key) || strings.Contains(body, pending.DiscoveryCode) {
		t.Fatal("request list disclosed verification material")
	}

	request("POST", approvePath, validBody, "", http.StatusForbidden)
	request("POST", acceptPath, `{"replace_existing":false}`, "", http.StatusForbidden)
	request("POST", acceptPath, `{}`, csrf, http.StatusBadRequest)
	request("POST", acceptPath, `{"replace_existing":null}`, csrf, http.StatusBadRequest)
	request("POST", acceptPath, `{"replace_existing":true}`, csrf, http.StatusConflict)
	request("POST", approvePath, `{"verification_code":"123"}`, csrf, http.StatusBadRequest)
	wrongCode := "0" + pending.DiscoveryCode[1:]
	if wrongCode == pending.DiscoveryCode {
		wrongCode = "1" + pending.DiscoveryCode[1:]
	}
	request("POST", approvePath, `{"verification_code":"`+wrongCode+`"}`, csrf, http.StatusForbidden)
	if _, err := store.DeviceByMAC(ctx, mac); !errors.Is(err, registry.ErrNotFound) {
		t.Fatal("an unconfirmed device entered the registry")
	}

	request("POST", approvePath, validBody, csrf, http.StatusOK)
	list = request("GET", path, "", "", http.StatusOK)
	if err := json.Unmarshal(list.Body.Bytes(), &items); err != nil || len(items) != 0 {
		t.Fatal("approved device remains on pending list")
	}
	receipt, err := store.DiscoveryStatus(ctx, digest, time.Now())
	if err != nil || receipt.Status != registry.RegistrationRegistered || receipt.Address == "" {
		t.Fatal("device cannot retrieve its approved registration")
	}
	log := request("GET", "/api/audit", "", "", http.StatusOK)
	if body := log.Body.String(); !strings.Contains(body, "discovery_approved") || strings.Contains(body, pending.DiscoveryCode) {
		t.Fatal("approval audit is missing or disclosed the verification code")
	}

	replacementKey := newKey()
	replacementPoll := sha256.Sum256([]byte("discovery polling after reinstallation"))
	replacement, err := store.SubmitDiscovery(ctx, mac, replacementKey, replacementPoll, time.Now())
	if err != nil || replacement.Status != registry.RegistrationPending {
		t.Fatalf("create pending replacement: %v", err)
	}
	list = request("GET", path, "", "", http.StatusOK)
	if err := json.Unmarshal(list.Body.Bytes(), &items); err != nil || len(items) != 1 ||
		items[0].ID != replacement.RequestID || !items[0].Replacement {
		t.Fatalf("expected a pending replacement: %v", err)
	}
	if body := list.Body.String(); strings.Contains(body, replacementKey) ||
		(replacement.DiscoveryCode != "" && strings.Contains(body, replacement.DiscoveryCode)) {
		t.Fatal("replacement list disclosed verification material")
	}
	replacePath := path + "/" + replacement.RequestID + "/accept"
	request("POST", replacePath, `{"replace_existing":false}`, csrf, http.StatusConflict)
	active, err := store.DeviceByMAC(ctx, mac)
	if err != nil || active.PublicKey != key {
		t.Fatalf("device key changed before approval: %v", err)
	}
	request("POST", replacePath, `{"replace_existing":true}`, csrf, http.StatusOK)
	replaced, err := store.DiscoveryStatus(ctx, replacementPoll, time.Now())
	if err != nil || replaced.Status != registry.RegistrationRegistered || replaced.Address != receipt.Address {
		t.Fatal("reinstalled device did not recover its registered address")
	}
	log = request("GET", "/api/audit", "", "", http.StatusOK)
	if body := log.Body.String(); !strings.Contains(body, "discovery_replaced") || strings.Contains(body, replacementKey) {
		t.Fatal("replacement audit is missing or disclosed the new key")
	}

	newDevicePoll := sha256.Sum256([]byte("second device approved from panel"))
	second, err := store.SubmitDiscovery(ctx, "02:00:00:00:00:3b", newKey(), newDevicePoll, time.Now())
	if err != nil || second.Status != registry.RegistrationPending {
		t.Fatalf("create second device discovery: %v", err)
	}
	request("POST", path+"/"+second.RequestID+"/accept", `{"replace_existing":false}`, csrf, http.StatusOK)
	accepted, err := store.DiscoveryStatus(ctx, newDevicePoll, time.Now())
	if err != nil || accepted.Status != registry.RegistrationRegistered || accepted.Address == "" || accepted.Address == receipt.Address {
		t.Fatal("new device approval did not assign a unique address")
	}
}
