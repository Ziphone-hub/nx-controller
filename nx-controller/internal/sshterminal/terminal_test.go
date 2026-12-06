package sshterminal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

const (
	testPassword = "a temporary terminal test password"
	testTarget   = "10.250.1.1:22"
)

type ptyCounts struct {
	Cols, Rows, PixelWidth, PixelHeight uint32
}

type testSSH struct {
	listener      net.Listener
	fingerprint   string
	passwordCalls atomic.Int32
	shells        atomic.Int32
	pty           chan ptyCounts
	resize        chan ptyCounts
	closed        chan struct{}
}

func sshServer(t *testing.T) *testSSH {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &testSSH{
		listener: listener, fingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
		pty: make(chan ptyCounts, 1), resize: make(chan ptyCounts, 1), closed: make(chan struct{}),
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(metadata ssh.ConnMetadata, secret []byte) (*ssh.Permissions, error) {
			server.passwordCalls.Add(1)
			if metadata.User() != "root" || string(secret) != testPassword {
				return nil, errors.New("invalid fixture password")
			}
			return nil, nil
		},
	}
	config.AddHostKey(signer)
	go server.serve(config)
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case <-server.closed:
		case <-time.After(5 * time.Second):
			t.Error("SSH fixture did not close")
		}
	})
	return server
}

func (server *testSSH) serve(config *ssh.ServerConfig) {
	defer close(server.closed)
	defer server.listener.Close()
	raw, err := server.listener.Accept()
	if err != nil {
		return
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	client, channels, globals, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return
	}
	defer client.Close()
	go ssh.DiscardRequests(globals)
	for channel := range channels {
		if channel.ChannelType() != "session" {
			_ = channel.Reject(ssh.Prohibited, "test session required")
			continue
		}
		session, requests, err := channel.Accept()
		if err == nil {
			server.serveSession(session, requests)
		}
	}
}

func (server *testSSH) serveSession(session ssh.Channel, requests <-chan *ssh.Request) {
	defer session.Close()
	for request := range requests {
		var ok bool
		switch request.Type {
		case "pty-req":
			var settings struct {
				Term                                string
				Cols, Rows, PixelWidth, PixelHeight uint32
				Modes                               string
			}
			ok = ssh.Unmarshal(request.Payload, &settings) == nil && settings.Term == "xterm-256color"
			if ok {
				server.pty <- ptyCounts{Cols: settings.Cols, Rows: settings.Rows}
			}
		case "shell":
			server.shells.Add(1)
			ok = true
			// Start writing before the shell reply to verify that the bridge
			// still delivers the browser's ready message first.
			go func() {
				_, _ = session.Write([]byte("\x1b[32mboot\x1b[0m\r\n"))
				_, _ = io.Copy(session, session)
			}()
		case "window-change":
			var size ptyCounts
			ok = ssh.Unmarshal(request.Payload, &size) == nil
			if ok {
				server.resize <- size
			}
		}
		if request.WantReply {
			_ = request.Reply(ok, nil)
		}
	}
}

func terminalSocket(t *testing.T, ctx context.Context, server *testSSH, pin string) (*websocket.Conn, <-chan error) {
	t.Helper()
	result := make(chan error, 1)
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := websocket.Accept(w, r, nil)
		if err != nil {
			result <- err
			return
		}
		defer connection.CloseNow()
		end := netip.MustParseAddrPort(testTarget).Addr()
		dial := func(ctx context.Context, network, requested string) (net.Conn, error) {
			if network != "tcp4" || requested != testTarget {
				t.Errorf("published SSH target = %q %q", network, requested)
				return nil, errors.New("unexpected test dial")
			}
			return (&net.Dialer{}).DialContext(ctx, network, server.listener.Addr().String())
		}
		result <- run(ctx, end, pin, connection, dial)
	}))
	t.Cleanup(web.Close)
	url := "wss" + strings.TrimPrefix(web.URL, "https")
	connection, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: web.Client()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.CloseNow() })
	return connection, result
}

func TestRunPinnedInteractiveSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := sshServer(t)
	socket, result := terminalSocket(t, ctx, server, server.fingerprint)
	write := func(kind websocket.MessageType, text string) {
		t.Helper()
		if err := socket.Write(ctx, kind, []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(wantKind websocket.MessageType, wantText string) {
		t.Helper()
		kind, data, err := socket.Read(ctx)
		if err != nil || kind != wantKind || string(data) != wantText {
			t.Fatalf("read WebSocket kind %v data %q err %v, want %v %q", kind, data, err, wantKind, wantText)
		}
	}
	write(websocket.MessageText, `{"password":"`+testPassword+`","cols":80,"rows":24}`)
	read(websocket.MessageText, `{"state":"ready"}`)
	read(websocket.MessageBinary, "\x1b[32mboot\x1b[0m\r\n")
	select {
	case size := <-server.pty:
		if size.Cols != 80 || size.Rows != 24 {
			t.Fatalf("PTY size = %+v", size)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	write(websocket.MessageBinary, "\x1b[A\x03")
	read(websocket.MessageBinary, "\x1b[A\x03")
	write(websocket.MessageText, `{"cols":101,"rows":36}`)
	select {
	case size := <-server.resize:
		if size.Cols != 101 || size.Rows != 36 {
			t.Fatalf("resize = %+v", size)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if server.passwordCalls.Load() != 1 || server.shells.Load() != 1 {
		t.Fatal("expected exactly one password check and one shell")
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("terminal did not close promptly after cancellation")
	}
	select {
	case <-server.closed:
	case <-time.After(time.Second):
		t.Fatal("router transport remained open after cancellation")
	}
}

func TestRunRejectsUnauthorizedStartup(t *testing.T) {
	for _, test := range []struct {
		name       string
		message    string
		wrongPin   bool
		want       error
		wantChecks int32
	}{
		{"wrong pin", `{"password":"` + testPassword + `","cols":80,"rows":24}`, true, ErrHostKey, 0},
		{"wrong password", `{"password":"wrong","cols":80,"rows":24}`, false, ErrAuthentication, 1},
		{"unknown target field", `{"password":"` + testPassword + `","cols":80,"rows":24,"host":"127.0.0.1"}`, false, ErrInvalidInput, 0},
		{"invalid width", `{"password":"` + testPassword + `","cols":401,"rows":24}`, false, ErrInvalidInput, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			server := sshServer(t)
			pin := server.fingerprint
			if test.wrongPin {
				pin = "SHA256:" + strings.Repeat("A", 43)
			}
			socket, result := terminalSocket(t, ctx, server, pin)
			if err := socket.Write(ctx, websocket.MessageText, []byte(test.message)); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				if !errors.Is(err, test.want) {
					t.Fatalf("Run error = %v, want %v", err, test.want)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if checks := server.passwordCalls.Load(); checks != test.wantChecks || server.shells.Load() != 0 {
				t.Fatalf("SSH checks = %d, shells = %d", checks, server.shells.Load())
			}
		})
	}
}

func TestValidFingerprint(t *testing.T) {
	canonical := "SHA256:" + strings.Repeat("A", 43)
	if !ValidFingerprint(canonical) {
		t.Fatal("canonical SHA256 fingerprint rejected")
	}
	for _, value := range []string{
		canonical + "=", " " + canonical, canonical[:len(canonical)-1] + "B",
		canonical[:len(canonical)-1] + "\n", strings.TrimPrefix(canonical, "SHA256:"),
	} {
		if ValidFingerprint(value) {
			t.Fatalf("non-canonical fingerprint accepted: %q", value)
		}
	}
}
