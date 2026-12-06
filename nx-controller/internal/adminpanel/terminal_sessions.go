package adminpanel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/coder/websocket"
	"nx-controller/internal/registry"
	"nx-controller/internal/regprotocol"
	"nx-controller/internal/sshterminal"
	"nx-controller/internal/wgconfig"
)

const (
	terminalTicketLifetime = 30 * time.Second
	maxTerminalTickets     = 16
	maxActiveTerminals     = 4
	maxTerminalKeyFile     = 256 * 1024
)

var errTerminalBusy = errors.New("terminal session limit reached")

type terminalHostKey struct {
	MAC                string `json:"mac"`
	WireGuardPublicKey string `json:"wireguard_public_key"`
	Fingerprint        string `json:"ssh_fingerprint"`
}

type terminalTarget struct {
	mac, publicKey, fingerprint string
	address                     netip.Addr
}

type terminalTicket struct {
	target  terminalTarget
	owner   [sha256.Size]byte
	expires time.Time
}

// Terminal enables interactive SSH only for devices with a configured host-key pin.
type Terminal struct {
	lifetime context.Context
	keys     map[string]terminalHostKey
	run      func(context.Context, netip.Addr, string, *websocket.Conn) error
	mu       sync.Mutex
	tickets  map[string]terminalTicket
	active   map[[sha256.Size]byte]context.CancelFunc
}

// ReadTerminal loads the administrator's out-of-band host-key pins.
func ReadTerminal(ctx context.Context, in io.Reader) (*Terminal, error) {
	data, err := io.ReadAll(io.LimitReader(in, maxTerminalKeyFile+1))
	if err != nil {
		return nil, errors.New("read SSH host-key file")
	}
	if len(data) > maxTerminalKeyFile {
		return nil, errors.New("SSH host-key file is too large")
	}
	var pins []terminalHostKey
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&pins); err != nil || decoder.Decode(new(any)) != io.EOF || len(pins) == 0 || len(pins) > 500 {
		return nil, errors.New("SSH host-key file must contain 1 to 500 host-key records")
	}
	terminal := &Terminal{
		lifetime: ctx,
		keys:     make(map[string]terminalHostKey, len(pins)),
		run:      sshterminal.Run,
		tickets:  make(map[string]terminalTicket),
		active:   make(map[[sha256.Size]byte]context.CancelFunc),
	}
	for _, pin := range pins {
		mac, err := regprotocol.CanonicalMAC(pin.MAC)
		if err != nil || mac != pin.MAC || !sshterminal.ValidFingerprint(pin.Fingerprint) {
			return nil, errors.New("SSH host-key record has an invalid MAC or fingerprint")
		}
		publicKey, err := regprotocol.ParsePublicKey(pin.WireGuardPublicKey)
		if err != nil || bytes.Equal(publicKey.Bytes(), make([]byte, 32)) {
			return nil, errors.New("SSH host-key record has an invalid WireGuard public key")
		}
		if _, exists := terminal.keys[mac]; exists {
			return nil, errors.New("SSH host-key records contain a duplicate MAC")
		}
		terminal.keys[mac] = pin
	}
	return terminal, nil
}

func (t *Terminal) target(device registry.Device) (terminalTarget, bool) {
	if t == nil || device.Blocked {
		return terminalTarget{}, false
	}
	pin, found := t.keys[device.MAC]
	address, err := netip.ParseAddr(device.Address)
	if !found || pin.WireGuardPublicKey != device.PublicKey || err != nil || !wgconfig.IsClientAddress(address) {
		return terminalTarget{}, false
	}
	return terminalTarget{device.MAC, device.PublicKey, pin.Fingerprint, address}, true
}

func (t *Terminal) issue(owner [sha256.Size]byte, target terminalTarget) (string, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	ticket := base64.RawURLEncoding.EncodeToString(random[:])
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, pending := range t.tickets {
		if !pending.expires.After(now) || pending.owner == owner {
			delete(t.tickets, id)
		}
	}
	if _, open := t.active[owner]; open || len(t.active) >= maxActiveTerminals || len(t.tickets) >= maxTerminalTickets {
		return "", errTerminalBusy
	}
	if t.lifetime.Err() != nil {
		return "", t.lifetime.Err()
	}
	t.tickets[ticket] = terminalTicket{target, owner, now.Add(terminalTicketLifetime)}
	return ticket, nil
}

func (t *Terminal) consume(ctx context.Context, owner [sha256.Size]byte, id string) (terminalTarget, context.Context, func(), bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	pending, found := t.tickets[id]
	if !found || pending.owner != owner {
		return terminalTarget{}, nil, nil, false
	}
	delete(t.tickets, id)
	if _, open := t.active[owner]; open || len(t.active) >= maxActiveTerminals || !pending.expires.After(time.Now()) ||
		t.lifetime.Err() != nil {
		return terminalTarget{}, nil, nil, false
	}
	runContext, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(t.lifetime, cancel)
	t.active[owner] = cancel
	release := func() {
		stop()
		cancel()
		t.mu.Lock()
		delete(t.active, owner)
		t.mu.Unlock()
	}
	return pending.target, runContext, release, true
}

func (t *Terminal) revoke(sessionToken string) {
	if t == nil {
		return
	}
	owner := sha256.Sum256([]byte(sessionToken))
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, pending := range t.tickets {
		if pending.owner == owner {
			delete(t.tickets, id)
		}
	}
	if cancel := t.active[owner]; cancel != nil {
		cancel()
	}
}
