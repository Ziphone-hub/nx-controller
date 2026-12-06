package adminpanel

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
)

func TestIsolatedLuCIOriginsAndRevocation(t *testing.T) {
	ctx := t.Context()
	const zone = "nx.example.test"
	const password = "temporary LuCI controller password"
	const mac = "02:00:00:00:00:0c"
	store, err := registry.Open(ctx, filepath.Join(t.TempDir(), "luci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	hash, err := adminauth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminCredential(ctx, hash); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := store.RegisterVerified(ctx, mac, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), time.Now())
	if err != nil {
		t.Fatal(err)
	}

	cert, ca := luciFixtureCertificate(t, zone)
	server := httptest.NewUnstartedServer(nil)
	port := uint16(server.Listener.Addr().(*net.TCPAddr).Port)
	luci, err := NewLuciProxy(ctx, zone, []uint16{port}, ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := luci.CheckCertificate(cert.Leaf); err != nil {
		t.Fatal(err)
	}
	invalidCert := *cert.Leaf
	invalidCert.DNSNames = []string{"panel." + zone}
	if luci.CheckCertificate(&invalidCert) == nil {
		t.Fatal("configured proxy accepted a certificate with no wildcard SAN")
	}
	running, canceled := make(chan struct{}, 1), make(chan struct{}, 1)
	luci.newDevice = func(address netip.Addr) (http.Handler, error) {
		if address.String() != device.Address {
			return nil, fmt.Errorf("unexpected upstream address %v", address)
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/cgi-bin/luci/pending":
				running <- struct{}{}
				<-r.Context().Done()
				canceled <- struct{}{}
			case "/cgi-bin/luci/":
				_, _ = io.WriteString(w, "Netis LuCI fixture")
			default:
				http.NotFound(w, r)
			}
		}), nil
	}
	server.Config.Handler = New(store, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, nil, nil, luci)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	defer server.Close()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("invalid fixture CA")
	}
	var dialer net.Dialer
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, server.Listener.Addr().String())
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	panelURL := "https://" + withHTTPSPort("panel."+zone, port)
	call := func(method, url, host, body, origin, site, csrf string, cookie *http.Cookie, want int) (*http.Response, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			r.Host = host
		}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		if csrf != "" {
			r.Header.Set("X-NX-CSRF", csrf)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != want {
			t.Fatalf("%s %s: got %d %q %v, want %d", method, r.URL.Path, response.StatusCode, data, err, want)
		}
		return response, data
	}
	decode := func(data []byte, target any) {
		t.Helper()
		if err := json.Unmarshal(data, target); err != nil {
			t.Fatal(err)
		}
	}
	icon, _ := call("GET", panelURL+"/", "", "", "", "", "", nil, 200)
	policy := icon.Header.Get("Content-Security-Policy")
	if !strings.Contains(policy, "frame-src "+luci.frameSource(port)) || strings.Contains(policy, "unsafe-eval") {
		t.Fatalf("unexpected panel CSP: %q", policy)
	}
	path := panelURL + "/api/devices/" + mac + "/luci-proxy"
	call("POST", path, "", "{}", panelURL, "same-origin", "", nil, 401)
	login, data := call("POST", panelURL+"/api/login", "", `{"password":"`+password+`"}`, panelURL, "same-origin", "", nil, 200)
	admin := login.Cookies()[0]
	var lease sessionReply
	decode(data, &lease)
	call("POST", path, "", "{}", panelURL, "same-origin", "", admin, 403)
	launch := func() (string, string, string) {
		t.Helper()
		_, data := call("POST", path, "", "{}", panelURL, "same-origin", lease.CSRFToken, admin, 201)
		var reply map[string]string
		decode(data, &reply)
		u, err := url.Parse(reply["url"])
		id := reply["id"]
		if err != nil || !luciID.MatchString(id) || u.Hostname() != id+".luci."+zone ||
			u.Path != luciStart || u.Scheme != "https" || len(u.Fragment) != 43 {
			t.Fatal("invalid launch response")
		}
		return "https://" + u.Host, u.Fragment, id
	}
	first, firstTicket, _ := launch()
	second, secondTicket, secondID := launch()
	if first == second {
		t.Fatal("separate sessions share a browser origin")
	}
	frame, data := call("GET", first+luciStart, "", "", "", "same-site", "", nil, 200)
	if strings.Contains(string(data), firstTicket) ||
		!strings.Contains(frame.Header.Get("Content-Security-Policy"), "frame-ancestors "+panelURL) ||
		frame.Header.Get("X-Frame-Options") != "" ||
		frame.Header.Get("Referrer-Policy") != "same-origin" {
		t.Fatal("bootstrap leaks a ticket or cannot be framed by the panel")
	}
	call("GET", first+"/api/session", "", "", "", "", "", admin, 401)
	call("GET", first+"/api/session", strings.TrimPrefix(panelURL, "https://"), "", "", "", "", admin, 421)
	call("GET", first+"/cgi-bin/luci/", "", "", "", "same-origin", "", nil, 401)
	ticketBody := func(ticket string) string { return `{"ticket":"` + ticket + `"}` }
	call("POST", first+"/_nx/redeem", "", ticketBody(firstTicket), second, "same-site", "", nil, 403)
	call("POST", second+"/_nx/redeem", "", ticketBody(firstTicket), second, "same-origin", "", nil, 403)
	redeem := func(origin, ticket string) *http.Cookie {
		t.Helper()
		reply, _ := call("POST", origin+"/_nx/redeem", "", ticketBody(ticket), origin, "same-origin", "", nil, 200)
		cookie := reply.Cookies()[0]
		if cookie.Name != luciCookie || !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" ||
			cookie.Path != "/" || cookie.SameSite != http.SameSiteStrictMode {
			t.Fatal("proxy cookie does not meet the host-only HTTPS policy")
		}
		return cookie
	}
	firstCookie := redeem(first, firstTicket)
	secondCookie := redeem(second, secondTicket)
	call("POST", first+"/_nx/redeem", "", ticketBody(firstTicket), first, "same-origin", "", nil, 403)
	call("GET", second+"/cgi-bin/luci/", "", "", "", "same-origin", "", firstCookie, 401)
	call("GET", second+"/cgi-bin/luci/", "", "", "", "same-origin", "", secondCookie, 200)
	call("POST", first+"/cgi-bin/luci/", "", "{}", second, "same-site", "", firstCookie, 403)
	call("POST", first+"/cgi-bin/luci/", "", "{}", first, "same-origin", "", firstCookie, 200)
	call("GET", first+"/cgi-bin/luci/", "", "", "", "same-site", "", firstCookie, 403)
	call("DELETE", panelURL+"/api/luci-proxy/"+secondID, "", "", panelURL, "same-origin", lease.CSRFToken, admin, 200)
	call("GET", second+"/cgi-bin/luci/", "", "", "", "same-origin", "", secondCookie, 404)
	_, data = call("GET", panelURL+"/api/session", "", "", "", "", "", admin, 200)
	var unchanged sessionReply
	decode(data, &unchanged)
	if !unchanged.ExpiresAt.Equal(lease.ExpiresAt) {
		t.Fatal("proxy traffic renewed the parent session")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, first+"/cgi-bin/luci/pending", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(firstCookie)
	go func() {
		response, err := client.Do(req)
		if err == nil {
			_ = response.Body.Close()
		}
	}()
	select {
	case <-running:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy request did not start")
	}
	call("POST", panelURL+"/api/logout", "", "{}", panelURL, "same-origin", lease.CSRFToken, admin, 200)
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("logout did not cancel the in-flight LuCI request")
	}
	call("GET", first+"/cgi-bin/luci/", "", "", "", "same-origin", "", firstCookie, 404)
}

func luciFixtureCertificate(t *testing.T, zone string) (tls.Certificate, []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	parameters := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LuCI proxy test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames:    []string{"panel." + zone, "*.luci." + zone},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, parameters, parameters, public, private)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
