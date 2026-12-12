// Package adminpanel serves the private NX Controller administration interface.
package adminpanel

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
	"nx-controller/internal/sshterminal"
)

//go:embed ui/index.html ui/styles.css ui/app.js ui/vendor/xterm/xterm.js ui/vendor/xterm/xterm.css ui/vendor/xterm/addon-fit.js
var assets embed.FS

const sessionCookie = "__Host-nx_admin"
const panelCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src blob:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

type Probe func(context.Context, netip.Addr) string

type panel struct {
	store     *registry.Store
	auth      *adminauth.Authenticator
	probe     Probe
	probeSlot chan struct{}
	access    []netip.Prefix
	cross     *http.CrossOriginProtection
	routes    *http.ServeMux
	terminal  *Terminal
	luci      *LuciProxy
	firmware  *firmwareGate
}

func New(store *registry.Store, access []netip.Prefix, probe Probe, terminal *Terminal, luci *LuciProxy) http.Handler {
	return NewWithAdminWireGuard(store, access, probe, terminal, luci, nil)
}

func NewWithAdminWireGuard(store *registry.Store, access []netip.Prefix, probe Probe, terminal *Terminal, luci *LuciProxy, wireGuard *AdminWireGuard) http.Handler {
	server := &panel{
		store: store, access: append([]netip.Prefix(nil), access...), probe: probe, probeSlot: make(chan struct{}, 1),
		auth: adminauth.New(store.AdminCredential), cross: http.NewCrossOriginProtection(), routes: http.NewServeMux(),
		terminal: terminal, luci: luci,
	}
	server.routes.HandleFunc("GET /{$}", indexPage(terminal != nil))
	server.routes.HandleFunc("GET /app.js", static("app.js", "text/javascript; charset=utf-8"))
	server.routes.HandleFunc("GET /styles.css", static("styles.css", "text/css; charset=utf-8"))
	server.routes.HandleFunc("POST /api/login", server.login)
	server.routes.HandleFunc("GET /api/session", server.authenticated(server.session))
	server.routes.HandleFunc("POST /api/session/activity", server.authenticated(server.activity))
	server.routes.HandleFunc("POST /api/logout", server.authenticated(server.logout))
	server.routes.HandleFunc("GET /api/admin-wireguard", server.authenticated(wireGuard.status))
	server.routes.HandleFunc("POST /api/admin-wireguard", server.authenticated(wireGuard.create))
	server.routes.HandleFunc("DELETE /api/admin-wireguard", server.authenticated(wireGuard.revoke))
	server.routes.HandleFunc("GET /api/devices", server.authenticated(server.devices))
	server.routes.HandleFunc("GET /api/devices.csv", server.authenticated(server.devicesCSV))
	server.routes.HandleFunc("POST /api/devices/bulk", server.authenticated(server.bulkDevices))
	server.routes.HandleFunc("GET /api/jobs", server.authenticated(server.wireGuardJobs))
	server.routes.HandleFunc("POST /api/jobs", server.authenticated(server.enqueueWireGuardJob))
	server.routes.HandleFunc("GET /api/jobs/{id}", server.authenticated(server.wireGuardJob))
	server.routes.HandleFunc("POST /api/jobs/{id}/cancel", server.authenticated(server.cancelWireGuardJob))
	server.routes.HandleFunc("GET /api/audit", server.authenticated(server.auditTrail))
	server.routes.HandleFunc("GET /api/devices/{mac}/management", server.authenticated(server.management))
	server.routes.HandleFunc("PUT /api/devices/{mac}/name", server.authenticated(server.renameDevice))
	server.routes.HandleFunc("PUT /api/devices/{mac}/group", server.authenticated(server.setDeviceGroup))
	server.routes.HandleFunc("GET /api/groups", server.authenticated(server.groups))
	server.routes.HandleFunc("POST /api/groups", server.authenticated(server.createGroup))
	server.routes.HandleFunc("PUT /api/groups/{id}", server.authenticated(server.renameGroup))
	server.routes.HandleFunc("DELETE /api/groups/{id}", server.authenticated(server.deleteGroup))
	server.routes.HandleFunc("GET /api/registrations", server.authenticated(server.registrations))
	server.routes.HandleFunc("POST /api/registrations/token/rotate", server.authenticated(server.rotateRegistrationToken))
	server.routes.HandleFunc("POST /api/registrations/{id}/approve", server.authenticated(server.approve))
	server.routes.HandleFunc("GET /api/discoveries", server.authenticated(server.discoveries))
	server.routes.HandleFunc("POST /api/discoveries/{id}/accept", server.authenticated(server.acceptDiscovery))
	server.routes.HandleFunc("POST /api/discoveries/{id}/approve", server.authenticated(server.approveDiscovery))
	server.routes.HandleFunc("POST /api/availability", server.authenticated(server.availability))
	if terminal != nil {
		server.firmware = &firmwareGate{run: sshterminal.RunFirmware}
		server.routes.HandleFunc("GET /api/firmware", server.authenticated(server.firmwareStatus))
		server.routes.HandleFunc("POST /api/devices/{mac}/firmware/stage", server.authenticated(server.stageFirmware))
		server.routes.HandleFunc("POST /api/firmware/{id}/apply", server.authenticated(server.applyFirmware))
		server.routes.HandleFunc("POST /api/firmware/{id}/discard", server.authenticated(server.discardFirmware))
		server.routes.HandleFunc("POST /api/firmware/{id}/release", server.authenticated(server.releaseFirmware))
		server.routes.HandleFunc("POST /api/devices/{mac}/terminal", server.authenticated(server.issueTerminal))
		server.routes.HandleFunc("GET /api/terminal", server.authenticated(server.webTerminal))
		server.routes.HandleFunc("GET /vendor/xterm/xterm.css", static("vendor/xterm/xterm.css", "text/css; charset=utf-8"))
		server.routes.HandleFunc("GET /vendor/xterm/xterm.js", static("vendor/xterm/xterm.js", "text/javascript; charset=utf-8"))
		server.routes.HandleFunc("GET /vendor/xterm/addon-fit.js", static("vendor/xterm/addon-fit.js", "text/javascript; charset=utf-8"))
	}
	if luci != nil {
		server.routes.HandleFunc("POST /api/devices/{mac}/luci-proxy", server.authenticated(server.issueLuci))
		server.routes.HandleFunc("DELETE /api/luci-proxy/{id}", server.authenticated(server.closeLuci))
	}
	return server
}

func (p *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", panelCSP)
	if r.TLS == nil || !p.permits(r.RemoteAddr) {
		failure(w, http.StatusForbidden, "private_access_required")
		return
	}
	if host, port, _ := dnsAuthority(r.Host); p.luci.isNamespace(host) {
		p.serveLuci(w, r, host, port)
		return
	}
	if p.luci.isNamespace(r.TLS.ServerName) {
		failure(w, http.StatusMisdirectedRequest, "luci_unavailable")
		return
	}
	if port, ok := p.luci.panelPort(r); ok {
		w.Header().Set("Content-Security-Policy", panelCSP+"; frame-src "+p.luci.frameSource(port))
	}
	if err := p.cross.Check(r); err != nil {
		failure(w, http.StatusForbidden, "origin_rejected")
		return
	}
	p.routes.ServeHTTP(w, r)
}

func remoteIP(remote string) (netip.Addr, bool) {
	address, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.Addr{}, false
	}
	return address.Addr().Unmap().WithZone(""), true
}

func (p *panel) permits(remote string) bool {
	source, ok := remoteIP(remote)
	if !ok {
		return false
	}
	for _, network := range p.access {
		if network.Contains(source) {
			return true
		}
	}
	return false
}

func static(name, contentType string) http.HandlerFunc {
	data, err := assets.ReadFile("ui/" + name)
	if err != nil {
		panic(err)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
	}
}

func indexPage(terminal bool) http.HandlerFunc {
	if !terminal {
		return static("index.html", "text/html; charset=utf-8")
	}
	data, err := assets.ReadFile("ui/index.html")
	if err != nil {
		panic(err)
	}
	page := string(data)
	return func(w http.ResponseWriter, r *http.Request) {
		var random [18]byte
		if _, err := rand.Read(random[:]); err != nil {
			failure(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		nonce := base64.RawStdEncoding.EncodeToString(random[:])
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		policy := w.Header().Get("Content-Security-Policy")
		w.Header().Set("Content-Security-Policy", strings.Replace(policy, "style-src 'self'", "style-src 'self' 'nonce-"+nonce+"'", 1))
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, strings.Replace(page, "<head>", "<head>\n<meta name=\"nx-style-nonce\" content=\""+nonce+"\">", 1))
		}
	}
}

func (p *panel) authenticated(next func(http.ResponseWriter, *http.Request, string, adminauth.Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err != nil {
			failure(w, http.StatusUnauthorized, "session_required")
			return
		}
		session, err := p.auth.Session(r.Context(), cookie.Value)
		if err != nil {
			authFailure(w, err)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead &&
			!adminauth.CheckCSRF(session, r.Header.Get("X-NX-CSRF")) {
			failure(w, http.StatusForbidden, "csrf_rejected")
			return
		}
		next(w, r, cookie.Value, session)
	}
}

type sessionReply struct {
	CSRFToken string    `json:"csrf_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func respondSession(w http.ResponseWriter, session adminauth.Session) {
	writeJSON(w, http.StatusOK, sessionReply{session.CSRFToken, session.ExpiresAt})
}

func setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", Expires: expires.UTC(),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	source, _ := remoteIP(r.RemoteAddr)
	token, session, err := p.auth.Login(r.Context(), source, request.Password)
	if err != nil {
		authFailure(w, err)
		return
	}
	if old, err := r.Cookie(sessionCookie); err == nil && old.Value != token {
		p.auth.Logout(old.Value)
		p.terminal.revoke(old.Value)
		p.luci.revoke(old.Value)
	}
	setSessionCookie(w, token, session.ExpiresAt)
	respondSession(w, session)
}

func (p *panel) session(w http.ResponseWriter, _ *http.Request, _ string, session adminauth.Session) {
	respondSession(w, session)
}

func (p *panel) activity(w http.ResponseWriter, r *http.Request, token string, _ adminauth.Session) {
	session, err := p.auth.Touch(r.Context(), token, r.Header.Get("X-NX-CSRF"))
	if err != nil {
		authFailure(w, err)
		return
	}
	setSessionCookie(w, token, session.ExpiresAt)
	respondSession(w, session)
}

func (p *panel) logout(w http.ResponseWriter, _ *http.Request, token string, _ adminauth.Session) {
	p.auth.Logout(token)
	p.terminal.revoke(token)
	p.luci.revoke(token)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	succeed(w)
}

func authFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, adminauth.ErrRateLimited):
		w.Header().Set("Retry-After", "30")
		failure(w, http.StatusTooManyRequests, "try_again")
	case errors.Is(err, adminauth.ErrUnavailable):
		failure(w, http.StatusServiceUnavailable, "unavailable")
	default:
		failure(w, http.StatusUnauthorized, "invalid_credentials")
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, result any) bool {
	return readJSONLimit(w, r, result, 16*1024)
}

func readJSONLimit(w http.ResponseWriter, r *http.Request, result any, limit int64) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		failure(w, http.StatusUnsupportedMediaType, "json_required")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil || decoder.Decode(new(any)) != io.EOF {
		failure(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	return true
}

func failure(w http.ResponseWriter, code int, reason string) {
	writeJSON(w, code, struct {
		Error string `json:"error"`
	}{reason})
}

func succeed(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, struct {
		OK bool `json:"ok"`
	}{true})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
