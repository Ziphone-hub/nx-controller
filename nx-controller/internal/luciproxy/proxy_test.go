package luciproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	fixtureService = "10.250.0.2"
	fixtureHost    = "isolated.luci.nx.example.com:8443"
	fixtureOrigin  = "https://" + fixtureHost
)

func TestProxyPreservesLuCIAuthorizationAndIsolatesSessions(t *testing.T) {
	server, roots := fixtureHTTPS(t, fixtureService, time.Now(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != fixtureService || r.TLS == nil {
			t.Errorf("upstream request used host %q and TLS %t", r.Host, r.TLS != nil)
		}
		for _, name := range []string{"Authorization", "Forwarded", "X-Forwarded-For", "X-NX-CSRF"} {
			if r.Header.Get(name) != "" {
				t.Errorf("upstream received %s", name)
			}
		}
		switch {
		case r.Method == http.MethodPost:
			if r.Header.Get("Cookie") != "" {
				t.Error("browser cookies leaked to the upstream")
			}
			if r.Header.Get("Origin") != "https://"+fixtureService ||
				r.Referer() != "https://"+fixtureService+"/cgi-bin/luci/" {
				t.Errorf("upstream origin %q, referer %q", r.Header.Get("Origin"), r.Referer())
			}
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "luci_username=root" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				t.Errorf("LuCI form request not preserved: %q, %v", body, err)
			}
			http.SetCookie(w, &http.Cookie{Name: "sysauth_https", Value: "upstream-session", Path: "/cgi-bin/luci", Secure: true, HttpOnly: true})
			http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "untrusted"})
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Content-Security-Policy", "frame-ancestors *")
			w.Header().Set("Cache-Control", "public")
			w.Header().Set("Refresh", "0; url=https://example.com/")
			w.Header().Set("WWW-Authenticate", "Basic")
			w.Header().Set("Link", "<https://example.com/>; rel=preload")
			w.Header().Set("Alt-Svc", "clear")
			w.Header().Set("Clear-Site-Data", "*")
			w.Header().Set("Location", "https://"+fixtureService+":443/cgi-bin/luci/admin?section=a#content")
			w.Header().Add("Trailer", "X-Untrusted")
			w.WriteHeader(http.StatusSeeOther)
			w.Header().Set("X-Untrusted", "must not pass")
		default:
			if r.Referer() != "" || r.Header.Get("Origin") != "" {
				t.Error("foreign browser origin or referer reached the device")
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("X-LuCI-Login-Required", "yes")
			_, _ = io.WriteString(w, r.Header.Get("Cookie"))
		}
	}))
	first := fixtureProxy(t, server, roots)
	second := fixtureProxy(t, server, roots)
	login := proxyRequest(http.MethodPost, "/cgi-bin/luci/?view=status", "luci_username=root")
	login.Header.Set("Cookie", "__Host-nx_admin=admin; __Host-nx_luci=proxy; sysauth_https=browser-session")
	login.Header.Set("Authorization", "Basic session-token")
	login.Header.Set("Forwarded", "for=192.0.2.1")
	login.Header.Set("X-Forwarded-For", "192.0.2.1")
	login.Header.Set("X-NX-CSRF", "panel-token")
	login.Header.Set("Origin", fixtureOrigin)
	login.Header.Set("Referer", fixtureOrigin+"/cgi-bin/luci/?secret=never-forward")
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	result := httptest.NewRecorder()
	result.Header().Set("Content-Security-Policy", "frame-ancestors https://panel.nx.example.com:8443")
	result.Header().Set("Cache-Control", "no-store")
	first.ServeHTTP(result, login)
	if result.Code != http.StatusSeeOther || result.Header().Get("Location") != "/cgi-bin/luci/admin?section=a#content" {
		t.Fatalf("login redirect: %d %q", result.Code, result.Header().Get("Location"))
	}
	for _, name := range []string{"Set-Cookie", "Access-Control-Allow-Origin", "Refresh", "WWW-Authenticate",
		"Link", "Alt-Svc", "Clear-Site-Data", "Trailer", "X-Untrusted"} {
		if result.Header().Get(name) != "" {
			t.Errorf("browser received an upstream %s header", name)
		}
	}
	if result.Header().Get("Content-Security-Policy") != "frame-ancestors https://panel.nx.example.com:8443" ||
		result.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("proxy removed or relaxed caller's response policy")
	}
	for i, proxy := range []http.Handler{first, second} {
		req := proxyRequest(http.MethodGet, "/cgi-bin/luci/admin", "")
		req.Header.Set("Cookie", "sysauth_https=ignored")
		req.Header.Set("Origin", "https://unrelated.example")
		req.Header.Set("Referer", "https://unrelated.example/token")
		result = httptest.NewRecorder()
		proxy.ServeHTTP(result, req)
		want := ""
		if i == 0 {
			want = "sysauth_https=upstream-session"
		}
		if result.Code != http.StatusOK || result.Body.String() != want || result.Header().Get("X-LuCI-Login-Required") != "yes" {
			t.Fatalf("session %d: %d %q", i, result.Code, result.Body)
		}
	}
}

func TestProxyRejectsOffDeviceRedirects(t *testing.T) {
	for _, location := range []string{
		"https://192.0.2.1/cgi-bin/luci/",
		"http://" + fixtureService + "/cgi-bin/luci/",
		"https://" + fixtureService + ":8443/cgi-bin/luci/",
		"//external.example/cgi-bin/luci/",
		"/cgi-bin/other",
		"/%2fother.example/cgi-bin/luci/",
		"/cgi-bin/luci/%252e%252e/other",
	} {
		t.Run(location, func(t *testing.T) {
			server, roots := fixtureHTTPS(t, fixtureService, time.Now(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", location)
				w.WriteHeader(http.StatusFound)
			}))
			res := httptest.NewRecorder()
			fixtureProxy(t, server, roots).ServeHTTP(res, proxyRequest(http.MethodGet, "/cgi-bin/luci/", ""))
			if res.Code != http.StatusBadGateway || res.Header().Get("Location") != "" {
				t.Fatalf("response contains unexpected redirect: %d %q", res.Code, res.Header().Get("Location"))
			}
		})
	}
}

func TestProxyMountAndMethodPolicy(t *testing.T) {
	var calls atomic.Int32
	server, roots := fixtureHTTPS(t, fixtureService, time.Now(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	proxy := fixtureProxy(t, server, roots)
	for _, test := range []struct {
		method, target, upgrade string
		status                  int
	}{
		{http.MethodGet, "/", "", http.StatusSeeOther},
		{http.MethodGet, "/cgi-bin/other", "", http.StatusNotFound},
		{http.MethodGet, "/cgi-bin/luciother", "", http.StatusNotFound},
		{http.MethodGet, "/cgi-bin/luci/../other", "", http.StatusBadRequest},
		{http.MethodGet, "/cgi-bin/luci/%2f..%2fother", "", http.StatusBadRequest},
		{http.MethodGet, "/cgi-bin/luci/%252f..%252fother", "", http.StatusBadRequest},
		{http.MethodGet, "//other.example/cgi-bin/luci", "", http.StatusBadRequest},
		{http.MethodGet, "https://other.example/cgi-bin/luci", "", http.StatusBadRequest},
		{http.MethodGet, "/cgi-bin/luci/", "websocket", http.StatusBadRequest},
		{http.MethodPost, "/luci-static/style.css", "", http.StatusMethodNotAllowed},
		{http.MethodOptions, "/ubus/", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/cgi-bin/cgi-exec", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/cgi-bin/cgi-exec/extra", "", http.StatusNotFound},
		{http.MethodGet, "/luci-static/style.css", "", http.StatusNoContent},
		{http.MethodPost, "/ubus//system.info", "", http.StatusNoContent},
		{http.MethodPost, "/cgi-bin/luci/admin/ubus/system.info", "", http.StatusNoContent},
		{http.MethodPost, "/cgi-bin/cgi-backup", "", http.StatusNoContent},
	} {
		req := proxyRequest(test.method, test.target, "")
		req.Header.Set("Upgrade", test.upgrade)
		res := httptest.NewRecorder()
		proxy.ServeHTTP(res, req)
		if res.Code != test.status {
			t.Errorf("%s %s returned %d, want %d", test.method, test.target, res.Code, test.status)
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("%d upstream calls, want 4", calls.Load())
	}
}

func TestProxyVerifiesUpstreamCertificate(t *testing.T) {
	for _, test := range []struct {
		name, san string
		date      time.Time
		trustCert bool
	}{
		{"untrusted", fixtureService, time.Now(), false},
		{"wrong IP", "10.250.0.3", time.Now(), true},
		{"expired", fixtureService, time.Now().Add(-4 * time.Hour), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, roots := fixtureHTTPS(t, test.san, test.date, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("upstream received HTTP from an unverified TLS peer")
			}))
			if !test.trustCert {
				roots = x509.NewCertPool()
			}
			res := httptest.NewRecorder()
			fixtureProxy(t, server, roots).ServeHTTP(res, proxyRequest(http.MethodGet, "/cgi-bin/luci/", ""))
			if res.Code != http.StatusBadGateway {
				t.Fatalf("certificate check returned %d, want 502", res.Code)
			}
		})
	}
}

func TestProxyRejectsNonServiceAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "10.250.0.1", "10.250.15.255", "10.251.0.1"} {
		if _, err := New(netip.MustParseAddr(address), x509.NewCertPool()); err == nil {
			t.Errorf("accepted non-service address %s", address)
		}
	}
	if _, err := New(netip.MustParseAddr(fixtureService), nil); err == nil {
		t.Error("accepted a service device without a configured CA")
	}
}

func TestProxyClosesUpstreamRequestOnSessionCancellation(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	server, roots := fixtureHTTPS(t, fixtureService, time.Now(), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(stopped)
	}))
	proxy := fixtureProxy(t, server, roots)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	request := proxyRequest(http.MethodGet, "/cgi-bin/luci/", "").WithContext(ctx)
	finished := make(chan int, 1)
	go func() {
		result := httptest.NewRecorder()
		proxy.ServeHTTP(result, request)
		finished <- result.Code
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not start the upstream HTTPS request")
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("router HTTPS request remained open after the proxy session closed")
	}
	select {
	case status := <-finished:
		if status != http.StatusBadGateway {
			t.Fatalf("interrupted upstream request returned %d", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("forwarder did not finish")
	}
}

func proxyRequest(method, target, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = fixtureHost
	r.TLS = &tls.ConnectionState{}
	return r
}

func fixtureProxy(t *testing.T, server *httptest.Server, roots *x509.CertPool) http.Handler {
	t.Helper()
	handler, err := New(netip.MustParseAddr(fixtureService), roots)
	if err != nil {
		t.Fatal(err)
	}
	proxy := handler.(*deviceProxy)
	proxy.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != fixtureService+":443" {
			t.Errorf("could not constrain dial target: %s %s", network, address)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", server.Listener.Addr().String())
	}
	t.Cleanup(func() { _ = proxy.Close() })
	return proxy
}

func fixtureHTTPS(t *testing.T, serverIP string, date time.Time, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Local LuCI proxy fixture"},
		NotBefore:             date.Add(-time.Hour),
		NotAfter:              date.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP(serverIP)},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(actual)
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, roots
}
