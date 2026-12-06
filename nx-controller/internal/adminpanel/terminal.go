package adminpanel

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"nx-controller/internal/adminauth"
	"nx-controller/internal/sshterminal"
)

const terminalProtocol = "nx-terminal-v1"

func (p *panel) issueTerminal(w http.ResponseWriter, r *http.Request, token string, _ adminauth.Session) {
	var request struct{}
	if !readJSON(w, r, &request) {
		return
	}
	device, err := p.store.DeviceByMAC(r.Context(), r.PathValue("mac"))
	if err != nil {
		storeFailure(w, err)
		return
	}
	target, ok := p.terminal.target(device)
	if !ok {
		failure(w, http.StatusForbidden, "terminal_unavailable")
		return
	}
	ticket, err := p.terminal.issue(sha256.Sum256([]byte(token)), target)
	switch {
	case errors.Is(err, errTerminalBusy):
		failure(w, http.StatusTooManyRequests, "terminal_busy")
	case err != nil:
		failure(w, http.StatusServiceUnavailable, "unavailable")
	default:
		writeJSON(w, http.StatusCreated, struct {
			Ticket string `json:"ticket"`
		}{ticket})
	}
}

func terminalTicketID(r *http.Request) (string, bool) {
	protocols := strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",")
	if len(protocols) != 2 || strings.TrimSpace(protocols[0]) != terminalProtocol {
		return "", false
	}
	ticket, ok := strings.CutPrefix(strings.TrimSpace(protocols[1]), "ticket.")
	if !ok || len(ticket) != base64.RawURLEncoding.EncodedLen(32) {
		return "", false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(ticket)
	return ticket, err == nil
}

func (p *panel) webTerminal(w http.ResponseWriter, r *http.Request, token string, _ adminauth.Session) {
	origins := r.Header.Values("Origin")
	site := r.Header.Get("Sec-Fetch-Site")
	if len(origins) != 1 || origins[0] != "https://"+r.Host || (site != "" && site != "same-origin") {
		failure(w, http.StatusForbidden, "origin_rejected")
		return
	}
	id, ok := terminalTicketID(r)
	if !ok {
		failure(w, http.StatusForbidden, "terminal_unavailable")
		return
	}
	target, ctx, release, ok := p.terminal.consume(r.Context(), sha256.Sum256([]byte(token)), id)
	if !ok {
		failure(w, http.StatusForbidden, "terminal_unavailable")
		return
	}
	defer release()
	if !p.terminalAuthorized(ctx, token, target) {
		failure(w, http.StatusForbidden, "terminal_unavailable")
		return
	}
	socket, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalProtocol}})
	if err != nil {
		return
	}
	defer socket.CloseNow()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go p.watchTerminal(ctx, cancel, token, target)

	err = p.terminal.run(ctx, target.address, target.fingerprint, socket)
	if err == nil {
		_ = socket.Close(websocket.StatusNormalClosure, "terminal_closed")
		return
	}
	code, reason := websocket.StatusInternalError, "terminal_connection"
	switch {
	case errors.Is(err, sshterminal.ErrHostKey):
		code, reason = websocket.StatusPolicyViolation, "terminal_host_key"
	case errors.Is(err, sshterminal.ErrAuthentication):
		code, reason = websocket.StatusPolicyViolation, "terminal_auth"
	case errors.Is(err, sshterminal.ErrInvalidInput):
		code, reason = websocket.StatusInvalidFramePayloadData, "terminal_invalid"
	case ctx.Err() != nil:
		code, reason = websocket.StatusGoingAway, "terminal_closed"
	}
	_ = socket.Close(code, reason)
}

func (p *panel) terminalAuthorized(ctx context.Context, token string, expected terminalTarget) bool {
	if _, err := p.auth.Session(ctx, token); err != nil {
		return false
	}
	device, err := p.store.DeviceByMAC(ctx, expected.mac)
	if err != nil {
		return false
	}
	target, ok := p.terminal.target(device)
	return ok && target == expected
}

func (p *panel) watchTerminal(ctx context.Context, cancel context.CancelFunc, token string, target terminalTarget) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check, finish := context.WithTimeout(ctx, 1500*time.Millisecond)
			authorized := p.terminalAuthorized(check, token, target)
			finish()
			if !authorized {
				cancel()
				return
			}
		}
	}
}
