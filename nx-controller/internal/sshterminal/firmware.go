package sshterminal

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"nx-controller/internal/wgconfig"
)

var (
	ErrFirmwareUncertain   = errors.New("Netis firmware command outcome is unknown")
	ErrFirmwareDenied      = errors.New("Netis firmware command was not dispatched")
	ErrFirmwareUnsupported = errors.New("Netis firmware wrapper is absent")
)

type FirmwareCommand struct {
	Action string
	ID     string
	SHA256 string
	Mode   string
	Image  io.Reader
}

type FirmwareReply struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Mode   string `json:"mode"`
	Size   int64  `json:"size"`
	Status string `json:"status,omitempty"`
}

const firmwareWrapper = "/usr/sbin/nx-safe-sysupgrade"

func ValidFirmwareID(value string) bool { return canonicalHex(value, 16) }

func ValidFirmwareSHA256(value string) bool { return canonicalHex(value, 32) }

func ValidFirmwareMode(mode string) bool { return mode == "keep" || mode == "clean" }

func ValidFirmwarePassword(password string) bool {
	return len(password) != 0 && len(password) <= maxPasswordBytes && utf8.ValidString(password) && !strings.ContainsRune(password, 0)
}

func canonicalHex(value string, length int) bool {
	if len(value) != length*2 {
		return false
	}
	raw, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(raw) == value
}

func (request FirmwareCommand) command() (string, bool) {
	switch request.Action {
	case "stage":
		if request.ID == "" && ValidFirmwareSHA256(request.SHA256) && ValidFirmwareMode(request.Mode) && request.Image != nil {
			return firmwareWrapper + " stage " + request.SHA256 + " " + request.Mode, true
		}
	case "apply":
		if ValidFirmwareID(request.ID) && ValidFirmwareSHA256(request.SHA256) && ValidFirmwareMode(request.Mode) && request.Image == nil {
			confirmation := "confirm"
			if request.Mode == "clean" {
				confirmation = "confirm-clean"
			}
			return strings.Join([]string{firmwareWrapper, "apply", request.ID, request.SHA256, request.Mode, confirmation}, " "), true
		}
	case "discard":
		if ValidFirmwareID(request.ID) && request.SHA256 == "" && request.Mode == "" && request.Image == nil {
			return firmwareWrapper + " discard " + request.ID, true
		}
	}
	return "", false
}

// RunFirmware sends only the selected, validated wrapper verb. The pinned
// root SSH connection is never reused. Authorization is checked again after
// authentication and before the remote command can start.
func RunFirmware(ctx context.Context, address netip.Addr, fingerprint, password string, request FirmwareCommand,
	authorize func(context.Context) bool,
) (FirmwareReply, error) {
	command, ok := request.command()
	if !ok || !wgconfig.IsClientAddress(address) || !ValidFingerprint(fingerprint) || !ValidFirmwarePassword(password) || authorize == nil {
		return FirmwareReply{}, ErrInvalidInput
	}
	source := netip.MustParsePrefix(wgconfig.ServerAddress).Addr()
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: source.AsSlice()}}
	handshake, cancel := context.WithTimeout(ctx, connectTime)
	defer cancel()
	target := net.JoinHostPort(address.String(), "22")
	tcp, err := dialer.DialContext(handshake, "tcp4", target)
	if err != nil {
		return FirmwareReply{}, ErrConnection
	}
	defer tcp.Close()
	stop := context.AfterFunc(ctx, func() { _ = tcp.Close() })
	defer stop()
	limit, _ := handshake.Deadline()
	if err := tcp.SetDeadline(limit); err != nil {
		return FirmwareReply{}, ErrConnection
	}
	client, err := authenticateSSH(tcp, target, fingerprint, password)
	password = ""
	if err != nil {
		return FirmwareReply{}, err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return FirmwareReply{}, ErrConnection
	}
	defer session.Close()
	if !authorize(handshake) {
		return FirmwareReply{}, ErrFirmwareDenied
	}
	if err := tcp.SetDeadline(time.Time{}); err != nil || ctx.Err() != nil {
		return FirmwareReply{}, ErrFirmwareDenied
	}
	session.Stdin = request.Image
	session.Stderr = io.Discard
	var response firmwareResponse
	session.Stdout = &response
	err = session.Run(command)
	return response.reply(request.Action, err)
}

type firmwareResponse struct {
	first [2048]byte
	size  int
	extra bool
}

func (out *firmwareResponse) Write(data []byte) (int, error) {
	n := copy(out.first[out.size:], data)
	out.size += n
	out.extra = out.extra || n != len(data)
	return len(data), nil
}

func (out *firmwareResponse) reply(action string, runErr error) (FirmwareReply, error) {
	if action == "stage" && out.size == 0 {
		var remoteExit interface {
			error
			ExitStatus() int
		}
		if errors.As(runErr, &remoteExit) && remoteExit.ExitStatus() == 127 {
			return FirmwareReply{}, ErrFirmwareUnsupported
		}
	}
	if action == "discard" {
		if runErr != nil || out.size != 0 {
			return FirmwareReply{}, ErrFirmwareUncertain
		}
		return FirmwareReply{}, nil
	}
	var result FirmwareReply
	raw := out.first[:out.size]
	if action == "apply" {
		// Native sysupgrade runs after the accepted line and can break SSH.
		// An incomplete line, or merely an SSH disconnect, is no receipt.
		line, _, found := bytes.Cut(raw, []byte("\n"))
		if !found {
			return FirmwareReply{}, ErrFirmwareUncertain
		}
		raw = line
	} else if out.extra || runErr != nil {
		return FirmwareReply{}, ErrFirmwareUncertain
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF {
		return FirmwareReply{}, ErrFirmwareUncertain
	}
	return result, nil
}
