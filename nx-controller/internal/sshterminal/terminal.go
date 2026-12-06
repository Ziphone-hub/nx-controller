// Package sshterminal bridges a signed-in administrator's browser to a single
// registered Netis SSH session.
package sshterminal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"nx-controller/internal/wgconfig"
)

var (
	ErrInvalidInput   = errors.New("invalid terminal input")
	ErrHostKey        = errors.New("unexpected router SSH host key")
	ErrConnection     = errors.New("cannot establish or maintain router SSH connection")
	ErrAuthentication = errors.New("router refused SSH password authentication")
)

const (
	initialMessageTime = 15 * time.Second
	connectTime        = 12 * time.Second
	outputWriteTime    = 8 * time.Second
	maxInputMessage    = 8192
	maxOutputFrame     = 16 * 1024
	maxPasswordBytes   = 1024
)

type terminalSize struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

func (size terminalSize) valid() bool {
	return size.Cols >= 2 && size.Cols <= 400 && size.Rows >= 2 && size.Rows <= 200
}

type initialMessage struct {
	terminalSize
	Password string `json:"password"`
}

// ValidFingerprint recognizes the canonical OpenSSH SHA256 fingerprint form.
func ValidFingerprint(value string) bool {
	encoded, ok := strings.CutPrefix(value, "SHA256:")
	if !ok || len(encoded) != base64.RawStdEncoding.EncodedLen(sha256.Size) {
		return false
	}
	digest, err := base64.RawStdEncoding.Strict().DecodeString(encoded)
	return err == nil && len(digest) == sha256.Size
}

// Run carries one interactive shell to the registered service address. The
// caller authenticates and owns the WebSocket and cancels ctx on revocation.
func Run(ctx context.Context, address netip.Addr, fingerprint string, socket *websocket.Conn) error {
	serverAddress := netip.MustParsePrefix(wgconfig.ServerAddress).Addr()
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: serverAddress.AsSlice()}}
	return run(ctx, address, fingerprint, socket, dialer.DialContext)
}

func run(ctx context.Context, address netip.Addr, fingerprint string, socket *websocket.Conn,
	dial func(context.Context, string, string) (net.Conn, error),
) error {
	if !wgconfig.IsClientAddress(address) {
		return ErrConnection
	}
	if !ValidFingerprint(fingerprint) {
		return ErrHostKey
	}
	socket.SetReadLimit(maxInputMessage)
	setup, err := readInitial(ctx, socket)
	if err != nil {
		return err
	}
	connectCtx, cancelConnect := context.WithTimeout(ctx, connectTime)
	defer cancelConnect()
	target := net.JoinHostPort(address.String(), "22")
	tcp, err := dial(connectCtx, "tcp4", target)
	if err != nil {
		return ErrConnection
	}
	defer tcp.Close()
	stopClosing := context.AfterFunc(ctx, func() { _ = tcp.Close() })
	defer stopClosing()
	deadline, _ := connectCtx.Deadline()
	if err := tcp.SetDeadline(deadline); err != nil {
		return ErrConnection
	}
	client, err := authenticateSSH(tcp, target, fingerprint, setup.Password)
	setup.Password = ""
	if err != nil {
		return err
	}
	session, err := client.NewSession()
	if err != nil {
		return ErrConnection
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
	if err := session.RequestPty("xterm-256color", setup.Rows, setup.Cols, modes); err != nil {
		return ErrConnection
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return ErrConnection
	}
	ready := make(chan struct{})
	outputCtx, stopOutput := context.WithCancel(ctx)
	defer stopOutput()
	output := terminalOutput{outputCtx, socket, ready}
	session.Stdout, session.Stderr = output, output
	if err := session.Shell(); err != nil {
		return ErrConnection
	}
	if err := tcp.SetDeadline(time.Time{}); err != nil {
		return ErrConnection
	}
	cancelConnect()
	if err := writeSocket(ctx, socket, websocket.MessageText, []byte(`{"state":"ready"}`)); err != nil {
		return nil
	}
	close(ready)
	return streamTerminal(ctx, socket, session, stdin)
}

func readInitial(ctx context.Context, socket *websocket.Conn) (initialMessage, error) {
	firstCtx, cancel := context.WithTimeout(ctx, initialMessageTime)
	defer cancel()
	kind, data, err := socket.Read(firstCtx)
	defer clear(data)
	if err != nil {
		return initialMessage{}, ErrInvalidInput
	}
	var setup initialMessage
	if kind != websocket.MessageText || !decodeMessage(data, &setup) || !setup.valid() ||
		len(setup.Password) == 0 || len(setup.Password) > maxPasswordBytes || strings.ContainsRune(setup.Password, 0) {
		return initialMessage{}, ErrInvalidInput
	}
	return setup, nil
}

func decodeMessage(data []byte, result any) bool {
	if !utf8.Valid(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(result) == nil && decoder.Decode(new(any)) == io.EOF
}

func authenticateSSH(tcp net.Conn, target, fingerprint, password string) (*ssh.Client, error) {
	var hostMatched atomic.Bool
	pendingPassword := password
	password = ""
	config := &ssh.ClientConfig{
		User: "root",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			// The callback also runs on rekey, so a change can never silently
			// replace the administrator's pinned public key.
			if ssh.FingerprintSHA256(key) != fingerprint {
				return ErrHostKey
			}
			hostMatched.Store(true)
			return nil
		},
		Auth: []ssh.AuthMethod{ssh.PasswordCallback(func() (string, error) {
			if !hostMatched.Load() || pendingPassword == "" {
				return "", ErrAuthentication
			}
			value := pendingPassword
			pendingPassword = ""
			return value, nil
		})},
	}
	conn, channels, requests, err := ssh.NewClientConn(tcp, target, config)
	attempted := pendingPassword == ""
	pendingPassword = ""
	switch {
	case errors.Is(err, ErrHostKey):
		return nil, ErrHostKey
	case err != nil && hostMatched.Load():
		return nil, ErrAuthentication
	case err != nil:
		return nil, ErrConnection
	case !attempted:
		_ = tcp.Close()
		return nil, ErrAuthentication
	default:
		return ssh.NewClient(conn, channels, requests), nil
	}
}

func streamTerminal(ctx context.Context, socket *websocket.Conn, session *ssh.Session, stdin io.Writer) error {
	fromBrowser := make(chan error, 1)
	go func() { fromBrowser <- readInput(ctx, socket, session, stdin) }()
	fromRouter := make(chan error, 1)
	go func() { fromRouter <- session.Wait() }()
	select {
	case <-ctx.Done():
		return nil
	case err := <-fromBrowser:
		return err
	case err := <-fromRouter:
		var exit *ssh.ExitError
		if err == nil || errors.As(err, &exit) || ctx.Err() != nil {
			return nil
		}
		return ErrConnection
	}
}

func readInput(ctx context.Context, socket *websocket.Conn, session *ssh.Session, stdin io.Writer) error {
	for {
		kind, data, err := socket.Read(ctx)
		if err != nil {
			return nil
		}
		switch kind {
		case websocket.MessageBinary:
			if _, err := stdin.Write(data); err != nil {
				return ErrConnection
			}
		case websocket.MessageText:
			var size terminalSize
			if !decodeMessage(data, &size) || !size.valid() {
				return ErrInvalidInput
			}
			if err := session.WindowChange(size.Rows, size.Cols); err != nil {
				return ErrConnection
			}
		default:
			return ErrInvalidInput
		}
	}
}

type terminalOutput struct {
	ctx    context.Context
	socket *websocket.Conn
	ready  <-chan struct{}
}

func (out terminalOutput) Write(data []byte) (int, error) {
	select {
	case <-out.ctx.Done():
		return 0, out.ctx.Err()
	case <-out.ready:
	}
	var written int
	for written < len(data) {
		end := min(written+maxOutputFrame, len(data))
		if err := writeSocket(out.ctx, out.socket, websocket.MessageBinary, data[written:end]); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

func writeSocket(ctx context.Context, socket *websocket.Conn, kind websocket.MessageType, data []byte) error {
	writeCtx, cancel := context.WithTimeout(ctx, outputWriteTime)
	defer cancel()
	return socket.Write(writeCtx, kind, data)
}
