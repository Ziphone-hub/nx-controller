package adminpanel

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
)

func TestAdminWireGuardQRIssuesOnlyOnePhoneProfile(t *testing.T) {
	store, err := registry.Open(t.Context(), filepath.Join(t.TempDir(), "nx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const password = "wireguard enrollment test password"
	credential, err := adminauth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SetAdminCredential(t.Context(), credential); err != nil {
		t.Fatal(err)
	}

	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes())
	var config, staged, phoneKey string
	tunnel, err := NewAdminWireGuard("vpn.example.test:51821", netip.MustParseAddrPort("192.168.5.1:9443"), true)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.run = func(_ context.Context, input, name string, args ...string) (string, error) {
		switch {
		case name == "wg" && args[0] == "show":
			switch args[2] {
			case "public-key":
				return publicKey, nil
			case "listen-port":
				return "51821", nil
			case "allowed-ips":
				if phoneKey != "" {
					return phoneKey + "\t10.251.0.2/32", nil
				}
				return "", nil
			}
		case name == "wg" && args[0] == "set":
			if args[4] == "remove" {
				phoneKey = ""
			} else {
				phoneKey = args[3]
			}
			return "", nil
		case name == "uci" && args[0] == "-X":
			return config, nil
		case name == "uci" && args[0] == "changes":
			return "", nil
		case name == "uci" && args[2] == "batch":
			staged = input
			return "", nil
		case name == "uci" && args[2] == "commit":
			if args[0] != "-p" {
				t.Fatal("commit must include the staging directory without replacing UCI's save path")
			}
			if strings.HasPrefix(staged, "delete ") {
				config = ""
			} else {
				if !strings.Contains(staged, ".public_key='"+phoneKey+"'") || strings.Contains(staged, "PrivateKey") {
					t.Fatal("only the applied phone public key belongs in UCI")
				}
				config = "network.nx_admin_phone=wireguard_nx_admin\n" +
					"network.nx_admin_phone.description='NX Controller phone'\n" +
					"network.nx_admin_phone.public_key='" + phoneKey + "'\n" +
					"network.nx_admin_phone.allowed_ips='10.251.0.2/32'"
			}
			return "", nil
		}
		t.Fatalf("unexpected command: %s %v", name, args)
		return "", nil
	}

	handler := NewWithAdminWireGuard(store, []netip.Prefix{
		netip.MustParsePrefix("192.168.5.0/24"), adminPhoneAddress,
	}, nil, nil, nil, tunnel)
	const path = "/api/admin-wireguard"
	var cookie *http.Cookie
	var session sessionReply
	call := func(method, path, source, body, csrf string, want int) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "https://192.168.5.1:9443"+path, strings.NewReader(body))
		request.RemoteAddr = source + ":12345"
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			request.AddCookie(cookie)
		}
		request.Header.Set("X-NX-CSRF", csrf)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, response.Code, want)
		}
		return response
	}
	const lan = "192.168.5.2"
	const phone = "10.251.0.2"
	call(http.MethodPost, path, lan, "", "", http.StatusUnauthorized)
	login := call(http.MethodPost, "/api/login", lan, "{\"password\":\""+password+"\"}", "", http.StatusOK)
	cookie = login.Result().Cookies()[0]
	if err := json.Unmarshal(login.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	status := call(http.MethodGet, path, lan, "", "", http.StatusOK)
	var wireGuard adminWGStatus
	if err := json.Unmarshal(status.Body.Bytes(), &wireGuard); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(wireGuard.AllowedIPs, ", "); got != "192.168.5.1/32, 10.250.0.0/20" {
		t.Fatalf("recommended routes = %q", got)
	}
	call(http.MethodPost, path, lan, "", "", http.StatusForbidden)
	call(http.MethodPost, path, phone, "", session.CSRFToken, http.StatusForbidden)
	issued := call(http.MethodPost, path, lan, "", session.CSRFToken, http.StatusOK)
	if issued.Header().Get("Content-Type") != "image/png" || issued.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("incorrect QR response headers")
	}
	if _, err := png.Decode(issued.Body); err != nil {
		t.Fatal(err)
	}
	original := phoneKey
	call(http.MethodPost, path, lan, "", session.CSRFToken, http.StatusConflict)
	call(http.MethodDelete, path, phone, "", session.CSRFToken, http.StatusForbidden)
	if !validAdminWGKey(original) || original != phoneKey {
		t.Fatal("the enrolled public key was replaced")
	}
	call(http.MethodDelete, path, lan, "", session.CSRFToken, http.StatusNoContent)
	if config != "" || phoneKey != "" {
		t.Fatal("enrollment was not revoked")
	}
}

func TestAdminWireGuardProfileRoutes(t *testing.T) {
	panel := netip.MustParseAddrPort("192.168.5.1:9443")
	for _, tt := range []struct {
		deviceAccess bool
		routes       string
	}{
		{false, "192.168.5.1/32"},
		{true, "192.168.5.1/32, 10.250.0.0/20"},
	} {
		wireGuard, err := NewAdminWireGuard("vpn.example.test:51821", panel, tt.deviceAccess)
		if err != nil {
			t.Fatal(err)
		}
		profile := wireGuard.profile("test-private-key", "test-server-key")
		if !strings.Contains(profile, "\nAllowedIPs = "+tt.routes+"\n") ||
			!strings.Contains(profile, "\nAddress = 10.251.0.2/32\n") {
			t.Fatalf("incorrect profile routes for device access %t", tt.deviceAccess)
		}
	}
}

func TestAdminWireGuardLeavesAnExistingPeerAlone(t *testing.T) {
	config := "network.test=wireguard_nx_admin\nnetwork.test.allowed_ips='10.0.0.0/24' '10.251.0.0/24'\n"
	if state := inspectAdminPhone(config, ""); state.state != "occupied" {
		t.Fatalf("configured peer state is %s", state.state)
	}
	if state := inspectAdminPhone("", "existing-key\t10.0.0.0/24,10.251.0.2/32"); state.state != "occupied" {
		t.Fatalf("active peer state is %s", state.state)
	}
	if state := inspectAdminPhone("network.nx_admin_phone=interface", ""); state.state != "occupied" {
		t.Fatalf("reserved UCI section state is %s", state.state)
	}
}
