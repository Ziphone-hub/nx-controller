package adminpanel

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"nx-controller/internal/adminauth"
)

const luciStart = "/_nx/start"
const luciBootstrap = `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>LuCI</title><script src="/_nx/start.js" defer></script></head>
<body><p id="status" role="status">LuCI…</p></body></html>`
const luciBootstrapScript = `"use strict";
const ticket = location.hash.slice(1);
history.replaceState(null, "", "/_nx/start");
const status = document.getElementById("status");
const russian = navigator.language.toLowerCase().startsWith("ru");
const unavailable = () => { status.textContent = russian ?
  "Сеанс LuCI недоступен. Откройте его заново из панели." :
  "This LuCI session is unavailable. Reopen it from the controller."; };
if (/^[A-Za-z0-9_-]{43}$/.test(ticket)) {
  fetch("/_nx/redeem", { method:"POST", headers:{"Content-Type":"application/json"},
    body:JSON.stringify({ticket}), credentials:"same-origin", redirect:"error" })
    .then(reply => {
      if (reply.ok) location.replace("/cgi-bin/luci/");
      else unavailable();
    }, unavailable);
} else {
  unavailable();
}`

func (p *panel) issueLuci(w http.ResponseWriter, r *http.Request, token string, _ adminauth.Session) {
	port, ok := p.luci.panelPort(r)
	if !ok {
		failure(w, http.StatusForbidden, "luci_unavailable")
		return
	}
	var request struct{}
	if !readJSON(w, r, &request) {
		return
	}
	device, err := p.store.DeviceByMAC(r.Context(), r.PathValue("mac"))
	if err != nil {
		storeFailure(w, err)
		return
	}
	address, ok := luciClientAddress(device)
	if !ok {
		failure(w, http.StatusForbidden, "luci_unavailable")
		return
	}
	session, bootstrap, err := p.luci.issue(token, device, address, port)
	switch {
	case errors.Is(err, errLuciBusy):
		failure(w, http.StatusTooManyRequests, "luci_busy")
	case err != nil:
		failure(w, http.StatusServiceUnavailable, "unavailable")
	default:
		go p.watchLuci(session)
		writeJSON(w, http.StatusCreated, struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		}{session.id, "https://" + session.authority + luciStart + "#" + bootstrap})
	}
}

func (p *panel) closeLuci(w http.ResponseWriter, r *http.Request, token string, _ adminauth.Session) {
	port, ok := p.luci.panelPort(r)
	if id := r.PathValue("id"); !ok || !luciID.MatchString(id) || port == 0 {
		failure(w, http.StatusForbidden, "luci_unavailable")
		return
	}
	p.luci.close(r.PathValue("id"), sha256.Sum256([]byte(token)))
	succeed(w)
}

func (p *panel) watchLuci(session *luciSession) {
	defer p.luci.close(session.id, session.owner)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-session.ctx.Done():
			return
		case <-ticker.C:
			check, cancel := context.WithTimeout(session.ctx, 1500*time.Millisecond)
			active := p.luciAuthorized(check, session)
			cancel()
			if !active {
				return
			}
		}
	}
}

func (p *panel) luciAuthorized(ctx context.Context, session *luciSession) bool {
	if !p.luci.live(session) {
		return false
	}
	if _, err := p.auth.Session(ctx, session.adminToken); err != nil {
		return false
	}
	device, err := p.store.DeviceByMAC(ctx, session.mac)
	if err != nil {
		return false
	}
	address, ok := luciClientAddress(device)
	return ok && address == session.address && device.PublicKey == session.publicKey
}

func (p *panel) serveLuci(w http.ResponseWriter, r *http.Request, host string, port uint16) {
	if !strings.EqualFold(r.TLS.ServerName, host) {
		failure(w, http.StatusMisdirectedRequest, "luci_unavailable")
		return
	}
	session := p.luci.atHost(host, port)
	if session == nil {
		failure(w, http.StatusNotFound, "luci_unavailable")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(session.ctx, cancel)
	defer stop()
	if !p.luciAuthorized(ctx, session) {
		p.luci.close(session.id, session.owner)
		failure(w, http.StatusForbidden, "luci_unavailable")
		return
	}
	w.Header().Del("X-Frame-Options")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Referrer-Policy", "same-origin")
	isBootstrap := strings.HasPrefix(r.URL.Path, "/_nx/")
	if isBootstrap {
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors "+session.panelOrigin)
		serveLuciBootstrap(p.luci, session, w, r)
		return
	}
	if !luciSameOrigin(r, session.authority, false) {
		failure(w, http.StatusForbidden, "origin_rejected")
		return
	}
	cookie, err := r.Cookie(luciCookie)
	if err != nil || !p.luci.hasCookie(session, cookie.Value) {
		failure(w, http.StatusUnauthorized, "luci_unavailable")
		return
	}
	// LuCI evaluates its own modules. This policy applies solely to the
	// per-session origin, which cannot read panel documents or cookies.
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-src 'self'; "+
			"form-action 'self'; base-uri 'none'; worker-src 'none'; frame-ancestors "+session.panelOrigin)
	if !p.luci.live(session) {
		failure(w, http.StatusForbidden, "luci_unavailable")
		return
	}
	session.upstream.ServeHTTP(w, r.WithContext(ctx))
}

func luciSameOrigin(r *http.Request, authority string, explicit bool) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != "https://"+authority) {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	return len(origins) == 1 || (!explicit && (r.Method == http.MethodGet || r.Method == http.MethodHead))
}

func serveLuciBootstrap(l *LuciProxy, session *luciSession, w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == luciStart:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, luciBootstrap)
	case r.Method == http.MethodGet && r.URL.Path == luciStart+".js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, luciBootstrapScript)
	case r.Method == http.MethodPost && r.URL.Path == "/_nx/redeem":
		if !luciSameOrigin(r, session.authority, true) {
			failure(w, http.StatusForbidden, "origin_rejected")
			return
		}
		var request struct {
			Ticket string `json:"ticket"`
		}
		if !readJSON(w, r, &request) {
			return
		}
		cookie, ok := l.redeem(session, request.Ticket)
		if !ok {
			failure(w, http.StatusForbidden, "luci_unavailable")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: luciCookie, Value: cookie, Path: "/",
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		succeed(w)
	default:
		failure(w, http.StatusNotFound, "luci_unavailable")
	}
}
