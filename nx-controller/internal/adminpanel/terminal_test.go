package adminpanel

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"nx-controller/internal/adminauth"
	"nx-controller/internal/registry"
)

func TestTerminalTicketIsSingleUseAndSessionBound(t *testing.T) {
	terminal := &Terminal{
		lifetime: t.Context(),
		tickets:  make(map[string]terminalTicket),
		active:   make(map[[32]byte]context.CancelFunc),
	}
	owner, other := [32]byte{1}, [32]byte{2}
	target := terminalTarget{mac: "02:00:00:00:00:01"}
	id, err := terminal.issue(owner, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := terminal.consume(t.Context(), other, id); ok {
		t.Fatal("ticket accepted for a different session")
	}
	actual, _, closeSession, ok := terminal.consume(t.Context(), owner, id)
	if !ok || actual != target {
		t.Fatalf("valid terminal ticket returned %v, %v", actual, ok)
	}
	defer closeSession()
	if _, _, _, ok := terminal.consume(t.Context(), owner, id); ok {
		t.Fatal("ticket was reusable")
	}
	if _, err := terminal.issue(owner, target); err != errTerminalBusy {
		t.Fatalf("second terminal returned %v", err)
	}
	expired, err := terminal.issue(other, target)
	if err != nil {
		t.Fatal(err)
	}
	stale := terminal.tickets[expired]
	stale.expires = time.Now().Add(-time.Second)
	terminal.tickets[expired] = stale
	if _, _, _, ok := terminal.consume(t.Context(), other, expired); ok {
		t.Fatal("expired ticket was accepted")
	}
}

func TestTerminalAuthorizationAndRevocation(t *testing.T) {
	ctx := t.Context()
	store, err := registry.Open(ctx, filepath.Join(t.TempDir(), "terminal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const password = "a temporary terminal test password"
	credential, err := adminauth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mac := "02:00:00:00:00:09"
	device, err := store.RegisterVerified(ctx, mac, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	pins, err := json.Marshal([]terminalHostKey{{mac, device.PublicKey, fingerprint}})
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := ReadTerminal(ctx, strings.NewReader(string(pins)))
	if err != nil {
		t.Fatal(err)
	}
	const address = "10.250.0.2"
	started, ended := make(chan bool, 4), make(chan struct{}, 4)
	terminal.run = func(ctx context.Context, addr netip.Addr, pin string, _ *websocket.Conn) error {
		started <- addr.String() == address && pin == fingerprint
		<-ctx.Done()
		ended <- struct{}{}
		return ctx.Err()
	}
	testServer := httptest.NewTLSServer(New(store, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, nil, terminal, nil))
	defer testServer.Close()
	client := testServer.Client()
	var cookie *http.Cookie
	var csrf string
	call := func(method, path, body string, sendCSRF bool, status int, decode any) http.Header {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, testServer.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if cookie != nil {
			request.AddCookie(cookie)
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if sendCSRF {
			request.Header.Set("X-NX-CSRF", csrf)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != status {
			data, _ := io.ReadAll(response.Body)
			t.Fatalf("%s %s returned %d (want %d): %s", method, path, response.StatusCode, status, data)
		}
		if decode != nil {
			if err := json.NewDecoder(response.Body).Decode(decode); err != nil {
				t.Fatal(err)
			}
		}
		return response.Header
	}
	devicePath := "/api/devices/" + mac
	ticketPath := devicePath + "/terminal"
	call(http.MethodPost, ticketPath, "{}", false, http.StatusUnauthorized, nil)
	var session sessionReply
	header := call(http.MethodPost, "/api/login", `{"password":"`+password+`"}`, false, http.StatusOK, &session)
	cookies := (&http.Response{Header: header}).Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login returned %d cookies", len(cookies))
	}
	cookie, csrf = cookies[0], session.CSRFToken

	var data struct {
		Address  string `json:"address"`
		Terminal bool   `json:"terminal"`
	}
	call(http.MethodGet, devicePath+"/management", "", false, http.StatusOK, &data)
	if !data.Terminal || data.Address != address {
		t.Fatalf("management capability = %+v", data)
	}
	call(http.MethodPost, ticketPath, "{}", false, http.StatusForbidden, nil)
	issue := func() string {
		t.Helper()
		var reply struct {
			Ticket string `json:"ticket"`
		}
		call(http.MethodPost, ticketPath, "{}", true, http.StatusCreated, &reply)
		return reply.Ticket
	}
	dial := func(id, origin string, valid bool) *websocket.Conn {
		t.Helper()
		deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		conn, response, err := websocket.Dial(deadline, "wss"+strings.TrimPrefix(testServer.URL, "https")+"/api/terminal", &websocket.DialOptions{
			HTTPClient:   client,
			HTTPHeader:   http.Header{"Origin": {origin}, "Cookie": {cookie.String()}, "Sec-Fetch-Site": {"same-origin"}},
			Subprotocols: []string{terminalProtocol, "ticket." + id},
		})
		if !valid {
			if err == nil || response == nil || response.StatusCode != http.StatusForbidden {
				if conn != nil {
					conn.CloseNow()
				}
				t.Fatalf("unauthorized WebSocket: %v, %v", response, err)
			}
			return nil
		}
		if err != nil || conn.Subprotocol() != terminalProtocol {
			t.Fatalf("authorized WebSocket: %v, %v", response, err)
		}
		t.Cleanup(func() { _ = conn.CloseNow() })
		conn.CloseRead(ctx)
		select {
		case correct := <-started:
			if !correct {
				t.Fatal("transport was given the wrong target or pin")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("terminal transport did not start")
		}
		return conn
	}
	waitClose := func() {
		t.Helper()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatal("terminal transport did not stop")
		}
	}
	id := issue()
	dial(id, "https://foreign.example", false)
	first := dial(id, testServer.URL, true)
	dial(id, testServer.URL, false)
	call(http.MethodPost, ticketPath, "{}", true, http.StatusTooManyRequests, nil)
	var initialExpiry sessionReply
	call(http.MethodGet, "/api/session", "", false, http.StatusOK, &initialExpiry)
	if !initialExpiry.ExpiresAt.Equal(session.ExpiresAt) {
		t.Fatal("terminal protocol renewed the session automatically")
	}
	if err := store.SetDeviceBlocked(ctx, mac, true); err != nil {
		t.Fatal(err)
	}
	waitClose()
	_ = first.CloseNow()
	call(http.MethodPost, ticketPath, "{}", true, http.StatusForbidden, nil)
	if err := store.SetDeviceBlocked(ctx, mac, false); err != nil {
		t.Fatal(err)
	}
	// Wait for the close handshake to relinquish the slot before opening again.
	deadline := time.Now().Add(5 * time.Second)
	for {
		terminal.mu.Lock()
		released := len(terminal.active) == 0
		terminal.mu.Unlock()
		if released {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("closed terminal still occupies an active slot")
		}
		time.Sleep(10 * time.Millisecond)
	}
	dial(issue(), testServer.URL, true)
	call(http.MethodPost, "/api/logout", "{}", true, http.StatusOK, nil)
	waitClose()
	call(http.MethodGet, devicePath+"/management", "", false, http.StatusUnauthorized, nil)
}
